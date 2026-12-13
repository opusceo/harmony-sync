// hs_catalog.cpp — native SQLite backend for the outbound catalog (Harmony Sync, D5 phase B).
//
// One exclusively owned SQLite connection per catalog id. All operations run as Node-API async
// work on the native thread pool behind the connection mutex (serial execution, never the UI
// thread); the JS thread only extracts plain values and builds results. Handles are
// shared_ptr-managed in a registry so lookup never exposes an unguarded raw pointer to ArkTS.
// After an uncertain termination (failed commit/rollback in any phase, including statement
// preparation, or an unconfirmed internal rollback) the connection is poisoned: retained without
// close, never used again, until process exit — the same fail-closed rule as TransactionBoundary.
//
// Only data statements may pass through exec/query: transaction control and connection
// configuration are reserved for the dedicated begin/commit/rollback/open paths (allowlist).
// Errors crossing into ArkTS are stable codes only (FK_VIOLATION, BUSY, CONSTRAINT, UNCERTAIN,
// FK_UNAVAILABLE, LIMIT_EXCEEDED, PRECISION_LOST, BAD_VALUE, BAD_ARG, MULTI_STATEMENT,
// PARAM_COUNT, NO_TX, TX_ACTIVE, TX_STALE, CLOSED, CONFIG_FAILED, NOT_ALLOWED, OPEN_FAILED,
// SQLITE_<ext>). No paths or raw SQLite text ever leave this module. There are no test or
// fault-injection inputs in this module.
#include <node_api.h>
#include <napi/native_api.h>

#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "sqlite3.h"

namespace {

constexpr int64_t kMaxRows = 10000;
constexpr int64_t kMaxBytes = 32 * 1024 * 1024;
constexpr int kBusyTimeoutMs = 1000;

struct Catalog {
  sqlite3* db = nullptr;
  bool uncertain = false;  // poisoned after an uncertain termination; retained, never closed/used again
  bool closed = false;
  bool inTx = false;
  int32_t currentToken = 0;
  std::mutex mu;           // serializes all operations on this connection

  ~Catalog() {
    if (db != nullptr && !uncertain) {
      sqlite3_close(db);
    }
    // uncertain: the handle is intentionally leaked (retained) until process exit
  }
};

std::map<int32_t, std::shared_ptr<Catalog>> g_registry;
std::mutex g_registryMu;
int32_t g_nextId = 1;

// Plain (thread-safe) SQL value: extracted on the JS thread, bound/stored on the pool thread.
struct SqlVal {
  enum Type { kNull, kInt, kReal, kText, kBlob } type = kNull;
  int64_t i = 0;
  double d = 0;
  std::string s;
  std::vector<uint8_t> b;
};

struct ResultData {
  bool ok = false;
  std::string code;
  int64_t changes = 0;
  std::vector<std::string> columns;
  std::vector<std::vector<SqlVal>> rows;
  bool closed = false;
  int64_t fk = -1;
  std::string version;
  std::string sourceId;
};

struct AsyncOp {
  std::shared_ptr<Catalog> cat;
  std::string op;
  int32_t token = 0;
  std::string arg;
  std::vector<SqlVal> params;
  ResultData result;
  napi_async_work work = nullptr;
  napi_deferred deferred = nullptr;
};

napi_value Fail(napi_env env, const char* code) {
  napi_throw_error(env, code, code);
  return nullptr;
}

std::string MapError(sqlite3* db) {
  const int ext = sqlite3_extended_errcode(db);
  if (ext == SQLITE_AUTH) return "NOT_ALLOWED";
  if (ext == SQLITE_CONSTRAINT_FOREIGNKEY) return "FK_VIOLATION";
  if ((ext & 0xFF) == SQLITE_BUSY) return "BUSY";
  if ((ext & 0xFF) == SQLITE_CONSTRAINT) return "CONSTRAINT";
  return "SQLITE_" + std::to_string(ext);
}

// --- statement allowlist -------------------------------------------------
std::string FirstKeyword(const std::string& sql) {
  size_t i = 0;
  const size_t n = sql.size();
  while (i < n) {
    const char c = sql[i];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') { i++; continue; }
    if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
      while (i < n && sql[i] != '\n') i++;
      continue;
    }
    if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
      i += 2;
      while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) i++;
      i = (i + 1 < n) ? i + 2 : n;
      continue;
    }
    break;
  }
  std::string kw;
  while (i < n) {
    const char c = sql[i];
    const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_';
    if (!alpha) break;
    kw += static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
    i++;
  }
  return kw;
}

void SkipWsComments(const std::string& sql, size_t* pos) {
  size_t i = *pos;
  const size_t n = sql.size();
  while (i < n) {
    const char c = sql[i];
    if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v') { i++; continue; }
    if (c == '-' && i + 1 < n && sql[i + 1] == '-') {
      while (i < n && sql[i] != '\n') i++;
      continue;
    }
    if (c == '/' && i + 1 < n && sql[i + 1] == '*') {
      i += 2;
      while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) i++;
      i = (i + 1 < n) ? i + 2 : n;
      continue;
    }
    break;
  }
  *pos = i;
}

std::string ReadIdentUpper(const std::string& sql, size_t* pos) {
  std::string name;
  size_t i = *pos;
  const size_t n = sql.size();
  while (i < n) {
    const char c = sql[i];
    const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    if (!ok) break;
    name += static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
    i++;
  }
  *pos = i;
  return name;
}

std::string PragmaName(const std::string& sql) {
  size_t i = 0;
  SkipWsComments(sql, &i);
  (void)ReadIdentUpper(sql, &i);  // PRAGMA
  SkipWsComments(sql, &i);
  std::string first = ReadIdentUpper(sql, &i);
  SkipWsComments(sql, &i);
  if (i < sql.size() && sql[i] == '.') {
    i++;
    SkipWsComments(sql, &i);
    return ReadIdentUpper(sql, &i);
  }
  return first;
}

// True when the statement uses a PRAGMA set form: PRAGMA name(value) or PRAGMA name=value,
// at the token position right after the pragma name (info pragmas take a queried object arg).
bool PragmaIsSetForm(const std::string& sql) {
  size_t i = 0;
  SkipWsComments(sql, &i);
  (void)ReadIdentUpper(sql, &i);  // PRAGMA
  SkipWsComments(sql, &i);
  (void)ReadIdentUpper(sql, &i);  // name or schema
  SkipWsComments(sql, &i);
  if (i < sql.size() && sql[i] == '.') {
    i++;
    SkipWsComments(sql, &i);
    (void)ReadIdentUpper(sql, &i);
    SkipWsComments(sql, &i);
  }
  return i < sql.size() && (sql[i] == '(' || sql[i] == '=');
}

bool PragmaIsInfo(const std::string& name) {
  static const char* kInfo[] = {
      "TABLE_INFO", "TABLE_XINFO", "INDEX_LIST", "INDEX_INFO", "INDEX_XINFO", "FOREIGN_KEY_LIST",
  };
  for (const char* info : kInfo) {
    if (name == info) return true;
  }
  return false;
}

bool StatementAllowed(const std::string& sql) {
  const std::string kw = FirstKeyword(sql);
  if (kw == "SELECT" || kw == "INSERT" || kw == "UPDATE" || kw == "DELETE" || kw == "REPLACE" ||
      kw == "CREATE" || kw == "DROP" || kw == "WITH") {
    return true;
  }
  if (kw == "PRAGMA") {
    // Two layers: the token-position set-form check here (deterministic even if the platform
    // build omits the authorizer) and the sqlite3 authorizer at prepare time. A set form
    // (PRAGMA name(value) or name=value) is denied unless it is an info pragma.
    const std::string name = PragmaName(sql);
    if (PragmaIsSetForm(sql) && !PragmaIsInfo(name)) return false;
    static const char* kReadPragmas[] = {
        "FOREIGN_KEYS", "FOREIGN_KEY_CHECK", "INTEGRITY_CHECK", "QUICK_CHECK", "JOURNAL_MODE",
        "SYNCHRONOUS", "TABLE_INFO", "TABLE_XINFO", "INDEX_LIST", "INDEX_INFO", "INDEX_XINFO",
        "FOREIGN_KEY_LIST", "USER_VERSION", "SCHEMA_VERSION", "DATA_VERSION", "DATABASE_LIST",
        "APPLICATION_ID", "ENCODING", "FREELIST_COUNT", "PAGE_COUNT", "MAX_PAGE_COUNT",
        "COMPILE_OPTIONS", "FUNCTION_LIST", "MODULE_LIST",
    };
    for (const char* allowed : kReadPragmas) {
      if (name == allowed) return true;
    }
    return false;
  }
  return false;
}


// Semantic statement authorization (the text allowlist above is only the first layer):
// ATTACH/DETACH are always denied, and a PRAGMA with an argument (a set form such as
// journal_mode(WAL) or foreign_keys=OFF, '=' or parenthesized) is denied unless it is an
// info pragma whose argument is a queried object name. Internal control statements issued by
// this module itself (open pragmas, BEGIN/COMMIT/ROLLBACK, FK verification reads) run under
// g_internal and are not subject to the deny rules.
thread_local bool g_internal = false;

struct InternalScope {
  bool prev;
  explicit InternalScope(bool v) : prev(g_internal) { g_internal = v; }
  ~InternalScope() { g_internal = prev; }
};

std::string UpperCopy(const char* text) {
  std::string out;
  if (text == nullptr) return out;
  for (const char* p = text; *p != '\0'; p++) {
    char c = *p;
    out += static_cast<char>(c >= 'a' && c <= 'z' ? c - 'a' + 'A' : c);
  }
  return out;
}

int CatalogAuthorizer(void*, int action, const char* p1, const char* p2, const char*, const char*) {
  if (g_internal) return SQLITE_OK;
  if (action == SQLITE_ATTACH || action == SQLITE_DETACH) return SQLITE_DENY;
  if (action == SQLITE_PRAGMA) {
    if (p2 == nullptr) return SQLITE_OK;  // read form
    const std::string name = UpperCopy(p1);
    static const char* kInfoPragmas[] = {
        "TABLE_INFO", "TABLE_XINFO", "INDEX_LIST", "INDEX_INFO", "INDEX_XINFO", "FOREIGN_KEY_LIST",
    };
    for (const char* info : kInfoPragmas) {
      if (name == info) return SQLITE_OK;
    }
    return SQLITE_DENY;
  }
  return SQLITE_OK;
}

// --- internal helpers (pool thread; no NAPI types) ------------------------
bool ExecInternal(sqlite3* db, const char* sql) {
  InternalScope scope(true);
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
  bool ok = true;
  while (true) {
    const int rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) break;
    if (rc != SQLITE_ROW) { ok = false; break; }
  }
  sqlite3_finalize(stmt);
  return ok;
}

bool ReadPragmaInt(sqlite3* db, const char* name, int64_t* out) {
  InternalScope scope(true);
  const std::string sql = std::string("PRAGMA ") + name;
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) return false;
  bool ok = false;
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    *out = sqlite3_column_int64(stmt, 0);
    ok = true;
  }
  sqlite3_finalize(stmt);
  return ok;
}

bool ReadPragmaText(sqlite3* db, const char* sql, std::string* out) {
  InternalScope scope(true);
  sqlite3_stmt* stmt = nullptr;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;
  bool ok = false;
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    const unsigned char* t = sqlite3_column_text(stmt, 0);
    const int n = sqlite3_column_bytes(stmt, 0);
    if (t != nullptr && n >= 0) { out->assign(reinterpret_cast<const char*>(t), static_cast<size_t>(n)); ok = true; }
  }
  sqlite3_finalize(stmt);
  return ok;
}

int RunControl(sqlite3* db, const char* sql) {
  InternalScope scope(true);
  sqlite3_stmt* stmt = nullptr;
  const int prc = sqlite3_prepare_v2(db, sql, -1, &stmt, nullptr);
  if (prc != SQLITE_OK) return prc;
  const int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  return rc;
}

struct StmtGuard {
  sqlite3_stmt* stmt = nullptr;
  ~StmtGuard() { if (stmt != nullptr) sqlite3_finalize(stmt); }
};


// Prepares exactly one statement (tail emptiness only; allowlist is checked by the caller on the
// JS thread before queueing and again here is unnecessary — the string is identical).
bool PrepareOne(sqlite3* db, const std::string& sql, sqlite3_stmt** out, std::string* errCode) {
  const char* tail = nullptr;
  const int rc = sqlite3_prepare_v2(db, sql.c_str(), static_cast<int>(sql.size()), out, &tail);
  if (rc != SQLITE_OK) {
    *errCode = MapError(db);
    return false;
  }
  if (tail != nullptr) {
    const char* p = tail;
    while (*p != '\0') {
      if (*p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') { p++; continue; }
      sqlite3_finalize(*out);
      *out = nullptr;
      *errCode = "MULTI_STATEMENT";
      return false;
    }
  }
  return true;
}

bool BindPlain(sqlite3_stmt* stmt, const std::vector<SqlVal>& params, std::string* errCode) {
  const int want = sqlite3_bind_parameter_count(stmt);
  if (static_cast<int>(params.size()) != want) {
    *errCode = "PARAM_COUNT";
    return false;
  }
  for (size_t i = 0; i < params.size(); i++) {
    const SqlVal& v = params[i];
    const int idx = static_cast<int>(i) + 1;
    int brc = SQLITE_OK;
    switch (v.type) {
      case SqlVal::kNull: brc = sqlite3_bind_null(stmt, idx); break;
      case SqlVal::kInt: brc = sqlite3_bind_int64(stmt, idx, v.i); break;
      case SqlVal::kReal: brc = sqlite3_bind_double(stmt, idx, v.d); break;
      case SqlVal::kText: brc = sqlite3_bind_text(stmt, idx, v.s.data(), static_cast<int>(v.s.size()), SQLITE_TRANSIENT); break;
      case SqlVal::kBlob:
        brc = sqlite3_bind_blob(stmt, idx, v.b.empty() ? nullptr : v.b.data(), static_cast<int>(v.b.size()), SQLITE_TRANSIENT);
        break;
    }
    if (brc != SQLITE_OK) {
      *errCode = "BAD_VALUE";
      return false;
    }
  }
  return true;
}

SqlVal CellPlain(sqlite3_stmt* stmt, int col) {
  SqlVal v;
  const int type = sqlite3_column_type(stmt, col);
  if (type == SQLITE_INTEGER) {
    v.type = SqlVal::kInt;
    v.i = sqlite3_column_int64(stmt, col);
  } else if (type == SQLITE_FLOAT) {
    v.type = SqlVal::kReal;
    v.d = sqlite3_column_double(stmt, col);
  } else if (type == SQLITE_TEXT) {
    v.type = SqlVal::kText;
    const unsigned char* t = sqlite3_column_text(stmt, col);
    const int n = sqlite3_column_bytes(stmt, col);
    if (t != nullptr && n > 0) v.s.assign(reinterpret_cast<const char*>(t), static_cast<size_t>(n));
  } else if (type == SQLITE_BLOB) {
    v.type = SqlVal::kBlob;
    const void* b = sqlite3_column_blob(stmt, col);
    const int n = sqlite3_column_bytes(stmt, col);
    if (b != nullptr && n > 0) {
      const uint8_t* p = static_cast<const uint8_t*>(b);
      v.b.assign(p, p + n);
    }
  } else {
    v.type = SqlVal::kNull;
  }
  return v;
}

// --- operation dispatch (pool thread) -------------------------------------
void RunOp(AsyncOp* op) {
  Catalog& c = *op->cat;
  ResultData& r = op->result;
  const std::string& kind = op->op;
  auto fail = [&](const std::string& code) {
    r.ok = false;
    r.code = code;
  };
  auto usable = [&]() -> bool {
    if (c.uncertain) { fail("UNCERTAIN"); return false; }
    if (c.closed || c.db == nullptr) { fail("CLOSED"); return false; }
    return true;
  };

  if (kind == "open") {
    if (c.uncertain) { fail("UNCERTAIN"); return; }
    if (c.db != nullptr) { fail("BAD_ARG"); return; }
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(op->arg.c_str(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
      if (db != nullptr) sqlite3_close(db);
      fail("OPEN_FAILED");
      return;
    }
    sqlite3_busy_timeout(db, kBusyTimeoutMs);
    bool good = ExecInternal(db, "PRAGMA journal_mode=DELETE") && ExecInternal(db, "PRAGMA synchronous=FULL") &&
                ExecInternal(db, "PRAGMA foreign_keys=ON");
    std::string jm;
    int64_t sync = -1;
    int64_t fk = -1;
    good = good && ReadPragmaText(db, "PRAGMA journal_mode", &jm) && (jm == "delete") &&
           ReadPragmaInt(db, "synchronous", &sync) && sync == 2 &&
           ReadPragmaInt(db, "foreign_keys", &fk) && fk == 1;
    if (good && ::chmod(op->arg.c_str(), 0600) != 0) good = false;
    if (!good) {
      sqlite3_close(db);
      fail("CONFIG_FAILED");
      return;
    }
    c.db = db;
    c.closed = false;
    r.version = sqlite3_libversion();
    r.sourceId = sqlite3_sourceid();
    r.ok = true;
    return;
  }

  if (kind == "close") {
    if (c.uncertain) {
      r.ok = true;
      r.closed = false;
      return;
    }
    if (c.inTx) { fail("TX_ACTIVE"); return; }
    if (c.db != nullptr) {
      if (sqlite3_close(c.db) != SQLITE_OK) {
        c.uncertain = true;
        r.ok = true;
        r.closed = false;
        return;
      }
      c.db = nullptr;
    }
    c.closed = true;
    c.currentToken = 0;
    r.ok = true;
    r.closed = true;
    return;
  }

  if (kind == "foreignKeys") {
    if (!usable()) return;
    int64_t v = -1;
    if (!ReadPragmaInt(c.db, "foreign_keys", &v)) { fail("SQLITE_ERROR"); return; }
    r.fk = v;
    r.ok = true;
    return;
  }

  if (kind == "begin") {
    if (!usable()) return;
    if (c.inTx) { fail("TX_ACTIVE"); return; }
    int64_t fk = -1;
    if (!ReadPragmaInt(c.db, "foreign_keys", &fk) || fk != 1) {
      if (!ExecInternal(c.db, "PRAGMA foreign_keys=ON") || !ReadPragmaInt(c.db, "foreign_keys", &fk) || fk != 1) {
        fail("FK_UNAVAILABLE");
        return;
      }
    }
    if (RunControl(c.db, "BEGIN IMMEDIATE") != SQLITE_DONE) {
      fail(MapError(c.db));
      return;
    }
    c.inTx = true;
    if (!ReadPragmaInt(c.db, "foreign_keys", &fk) || fk != 1) {
      if (RunControl(c.db, "ROLLBACK") != SQLITE_DONE) {
        c.uncertain = true;
        c.inTx = false;
        fail("UNCERTAIN");
        return;
      }
      c.inTx = false;
      fail("FK_UNAVAILABLE");
      return;
    }
    c.currentToken = op->token;
    r.ok = true;
    return;
  }

  if (kind == "commit" || kind == "rollback") {
    if (!usable()) return;
    if (!c.inTx) { fail("NO_TX"); return; }
    if (op->token != c.currentToken || c.currentToken == 0) { fail("TX_STALE"); return; }
    c.currentToken = 0;
    const int rc = RunControl(c.db, kind == "commit" ? "COMMIT" : "ROLLBACK");
    c.inTx = false;
    if (rc != SQLITE_DONE) {
      c.uncertain = true;
      fail("UNCERTAIN");
      return;
    }
    r.ok = true;
    return;
  }

  if (kind == "exec" || kind == "query") {
    if (!usable()) return;
    if (op->token != c.currentToken || c.currentToken == 0) { fail("TX_STALE"); return; }
    StmtGuard g;
    std::string err;
    if (!PrepareOne(c.db, op->arg, &g.stmt, &err)) { fail(err); return; }
    if (!BindPlain(g.stmt, op->params, &err)) { fail(err); return; }
    if (kind == "exec") {
      while (true) {
        const int rc = sqlite3_step(g.stmt);
        if (rc == SQLITE_DONE) break;
        if (rc != SQLITE_ROW) {
          // SQLite may have rolled the transaction back by itself (e.g. RAISE(ROLLBACK),
          // SQLITE_FULL): resync our view from the engine so no later statement can run
          // unattended in autocommit on a stale token.
          if (c.inTx && sqlite3_get_autocommit(c.db) != 0) {
            c.inTx = false;
            c.currentToken = 0;
          }
          fail(MapError(c.db));
          return;
        }
      }
      r.changes = sqlite3_changes64(c.db);
      r.ok = true;
      return;
    }
    const int cols = sqlite3_column_count(g.stmt);
    for (int i = 0; i < cols; i++) {
      const char* cn = sqlite3_column_name(g.stmt, i);
      r.columns.push_back(cn != nullptr ? cn : "");
    }
    int64_t rowCount = 0;
    int64_t byteCount = 0;
    while (true) {
      const int rc = sqlite3_step(g.stmt);
      if (rc == SQLITE_DONE) break;
      if (rc != SQLITE_ROW) {
        if (c.inTx && sqlite3_get_autocommit(c.db) != 0) {
          c.inTx = false;
          c.currentToken = 0;
        }
        fail(MapError(c.db));
        return;
      }
      rowCount++;
      if (rowCount > kMaxRows) { fail("LIMIT_EXCEEDED"); return; }
      std::vector<SqlVal> row;
      row.reserve(static_cast<size_t>(cols));
      for (int i = 0; i < cols; i++) {
        SqlVal cell = CellPlain(g.stmt, i);
        if (cell.type == SqlVal::kText) byteCount += static_cast<int64_t>(cell.s.size());
        if (cell.type == SqlVal::kBlob) byteCount += static_cast<int64_t>(cell.b.size());
        byteCount += 16;
        if (byteCount > kMaxBytes) { fail("LIMIT_EXCEEDED"); return; }
        row.push_back(std::move(cell));
      }
      r.rows.push_back(std::move(row));
    }
    r.ok = true;
    return;
  }

  fail("BAD_ARG");
}

void Execute(napi_env env, void* data) {
  (void)env;
  auto* op = static_cast<AsyncOp*>(data);
  std::lock_guard<std::mutex> lock(op->cat->mu);
  RunOp(op);
}

// --- JS-thread extraction / result building --------------------------------
bool GetUtf8(napi_env env, napi_value v, std::string* out) {
  size_t len = 0;
  if (napi_get_value_string_utf8(env, v, nullptr, 0, &len) != napi_ok) return false;
  std::vector<char> buf(len + 1, '\0');
  size_t got = 0;
  if (napi_get_value_string_utf8(env, v, buf.data(), len + 1, &got) != napi_ok) return false;
  out->assign(buf.data(), got);
  return true;
}

bool ParseInt64Strict(const std::string& s, int64_t* out) {
  if (s.empty()) return false;
  size_t i = (s[0] == '-') ? 1 : 0;
  if (i >= s.size()) return false;
  for (size_t j = i; j < s.size(); j++) {
    if (s[j] < '0' || s[j] > '9') return false;
  }
  errno = 0;
  char* end = nullptr;
  const long long v = std::strtoll(s.c_str(), &end, 10);
  if (errno == ERANGE || end == nullptr || *end != '\0') return false;
  *out = static_cast<int64_t>(v);
  return true;
}

// Returns false with a JS exception already thrown (stable code as message).
bool ExtractValue(napi_env env, napi_value v, SqlVal* out) {
  napi_valuetype t;
  if (napi_typeof(env, v, &t) != napi_ok) { Fail(env, "BAD_VALUE"); return false; }
  switch (t) {
    case napi_null:
    case napi_undefined:
      out->type = SqlVal::kNull;
      return true;
    case napi_boolean: {
      bool b = false;
      napi_get_value_bool(env, v, &b);
      out->type = SqlVal::kInt;
      out->i = b ? 1 : 0;
      return true;
    }
    case napi_number: {
      double d = 0;
      napi_get_value_double(env, v, &d);
      if (!std::isfinite(d)) { Fail(env, "BAD_VALUE"); return false; }
      if (std::floor(d) == d) {
        if (d < -9007199254740991.0 || d > 9007199254740991.0) { Fail(env, "PRECISION_LOST"); return false; }
        out->type = SqlVal::kInt;
        out->i = static_cast<int64_t>(d);
      } else {
        out->type = SqlVal::kReal;
        out->d = d;
      }
      return true;
    }
    case napi_string: {
      std::string s;
      if (!GetUtf8(env, v, &s)) { Fail(env, "BAD_VALUE"); return false; }
      out->type = SqlVal::kText;
      out->s = std::move(s);
      return true;
    }
    case napi_object: {
      bool isTyped = false;
      napi_is_typedarray(env, v, &isTyped);
      if (isTyped) {
        napi_typedarray_type at = napi_uint8_array;
        size_t len = 0;
        void* data = nullptr;
        size_t byteOff = 0;
        napi_value buf = nullptr;
        if (napi_get_typedarray_info(env, v, &at, &len, &data, &buf, &byteOff) != napi_ok) { Fail(env, "BAD_VALUE"); return false; }
        out->type = SqlVal::kBlob;
        if (len > 0 && data != nullptr) {
          const uint8_t* p = static_cast<const uint8_t*>(data);
          out->b.assign(p, p + len);
        }
        return true;
      }
      bool isBuffer = false;
      napi_is_arraybuffer(env, v, &isBuffer);
      if (isBuffer) {
        void* data = nullptr;
        size_t len = 0;
        napi_get_arraybuffer_info(env, v, &data, &len);
        out->type = SqlVal::kBlob;
        if (len > 0 && data != nullptr) {
          const uint8_t* p = static_cast<const uint8_t*>(data);
          out->b.assign(p, p + len);
        }
        return true;
      }
      bool hasI64 = false;
      napi_has_named_property(env, v, "int64", &hasI64);
      if (hasI64) {
        napi_value inner = nullptr;
        napi_get_named_property(env, v, "int64", &inner);
        napi_valuetype it;
        napi_typeof(env, inner, &it);
        if (it != napi_string) { Fail(env, "BAD_VALUE"); return false; }
        std::string s;
        if (!GetUtf8(env, inner, &s)) { Fail(env, "BAD_VALUE"); return false; }
        int64_t parsed = 0;
        if (!ParseInt64Strict(s, &parsed)) { Fail(env, "PRECISION_LOST"); return false; }
        out->type = SqlVal::kInt;
        out->i = parsed;
        return true;
      }
      Fail(env, "BAD_VALUE");
      return false;
    }
    default:
      Fail(env, "BAD_VALUE");
      return false;
  }
}

napi_value ToJsValue(napi_env env, const SqlVal& v) {
  switch (v.type) {
    case SqlVal::kNull: {
      napi_value out = nullptr;
      napi_get_null(env, &out);
      return out;
    }
    case SqlVal::kInt: {
      if (v.i >= -9007199254740991LL && v.i <= 9007199254740991LL) {
        napi_value out = nullptr;
        napi_create_double(env, static_cast<double>(v.i), &out);
        return out;
      }
      napi_value obj = nullptr;
      napi_create_object(env, &obj);
      napi_value s = nullptr;
      const std::string text = std::to_string(v.i);
      napi_create_string_utf8(env, text.c_str(), text.size(), &s);
      napi_set_named_property(env, obj, "int64", s);
      return obj;
    }
    case SqlVal::kReal: {
      napi_value out = nullptr;
      napi_create_double(env, v.d, &out);
      return out;
    }
    case SqlVal::kText: {
      napi_value out = nullptr;
      napi_create_string_utf8(env, v.s.data(), v.s.size(), &out);
      return out;
    }
    default: {
      napi_value buf = nullptr;
      void* data = nullptr;
      napi_create_arraybuffer(env, v.b.size(), &data, &buf);
      if (!v.b.empty() && data != nullptr) std::memcpy(data, v.b.data(), v.b.size());
      napi_value out = nullptr;
      napi_create_typedarray(env, napi_uint8_array, v.b.size(), buf, 0, &out);
      return out;
    }
  }
}

void Complete(napi_env env, napi_status status, void* data) {
  auto* op = static_cast<AsyncOp*>(data);
  if (status == napi_ok && op->result.ok) {
    napi_value out = nullptr;
    napi_create_object(env, &out);
    const ResultData& r = op->result;
    if (op->op == "exec") {
      napi_value ch = nullptr;
      napi_create_double(env, static_cast<double>(r.changes), &ch);
      napi_set_named_property(env, out, "changes", ch);
    } else if (op->op == "query") {
      napi_value cols = nullptr;
      napi_create_array_with_length(env, static_cast<uint32_t>(r.columns.size()), &cols);
      for (size_t i = 0; i < r.columns.size(); i++) {
        napi_value s = nullptr;
        napi_create_string_utf8(env, r.columns[i].c_str(), r.columns[i].size(), &s);
        napi_set_element(env, cols, static_cast<uint32_t>(i), s);
      }
      napi_value rows = nullptr;
      napi_create_array(env, &rows);
      for (size_t ri = 0; ri < r.rows.size(); ri++) {
        napi_value row = nullptr;
        napi_create_array_with_length(env, static_cast<uint32_t>(r.rows[ri].size()), &row);
        for (size_t ci = 0; ci < r.rows[ri].size(); ci++) {
          napi_set_element(env, row, static_cast<uint32_t>(ci), ToJsValue(env, r.rows[ri][ci]));
        }
        napi_set_element(env, rows, static_cast<uint32_t>(ri), row);
      }
      napi_set_named_property(env, out, "columns", cols);
      napi_set_named_property(env, out, "rows", rows);
    } else if (op->op == "close") {
      napi_value b = nullptr;
      napi_get_boolean(env, r.closed, &b);
      napi_set_named_property(env, out, "closed", b);
    } else if (op->op == "foreignKeys") {
      napi_value n = nullptr;
      napi_create_int64(env, r.fk, &n);
      napi_set_named_property(env, out, "value", n);
    } else if (op->op == "open") {
      napi_value vs = nullptr;
      napi_value sid = nullptr;
      napi_create_string_utf8(env, r.version.c_str(), r.version.size(), &vs);
      napi_create_string_utf8(env, r.sourceId.c_str(), r.sourceId.size(), &sid);
      napi_set_named_property(env, out, "version", vs);
      napi_set_named_property(env, out, "sourceId", sid);
    }
    napi_resolve_deferred(env, op->deferred, out);
  } else {
    const std::string code = (status == napi_ok && !op->result.code.empty()) ? op->result.code : std::string("UNCERTAIN");
    napi_value codeStr = nullptr;
    napi_value msgStr = nullptr;
    napi_create_string_utf8(env, code.c_str(), code.size(), &codeStr);
    napi_create_string_utf8(env, code.c_str(), code.size(), &msgStr);
    napi_value err = nullptr;
    napi_create_error(env, codeStr, msgStr, &err);
    napi_reject_deferred(env, op->deferred, err);
  }
  napi_delete_async_work(env, op->work);
  delete op;
}

std::shared_ptr<Catalog> Lookup(napi_env env, napi_value v, bool* ok) {
  *ok = false;
  int32_t id = 0;
  if (napi_get_value_int32(env, v, &id) != napi_ok) { Fail(env, "BAD_ARG"); return nullptr; }
  std::lock_guard<std::mutex> lock(g_registryMu);
  auto it = g_registry.find(id);
  if (it == g_registry.end()) { Fail(env, "BAD_ARG"); return nullptr; }
  *ok = true;
  return it->second;
}

napi_value Version(napi_env env, napi_callback_info info) {
  (void)info;
  napi_value out = nullptr;
  napi_create_string_utf8(env, sqlite3_libversion(), NAPI_AUTO_LENGTH, &out);
  return out;
}

napi_value SourceId(napi_env env, napi_callback_info info) {
  (void)info;
  napi_value out = nullptr;
  napi_create_string_utf8(env, sqlite3_sourceid(), NAPI_AUTO_LENGTH, &out);
  return out;
}

napi_value Create(napi_env env, napi_callback_info info) {
  (void)info;
  auto c = std::make_shared<Catalog>();
  int32_t id = 0;
  {
    std::lock_guard<std::mutex> lock(g_registryMu);
    id = g_nextId++;
    g_registry[id] = c;
  }
  napi_value out = nullptr;
  napi_create_int32(env, id, &out);
  return out;
}

// asyncOp(id, op, token, arg, params) -> Promise<result>
// op: "open" | "close" | "begin" | "commit" | "rollback" | "exec" | "query" | "foreignKeys"
napi_value AsyncOpEntry(napi_env env, napi_callback_info info) {
  size_t argc = 5;
  napi_value argv[5] = {nullptr, nullptr, nullptr, nullptr, nullptr};
  napi_get_cb_info(env, info, &argc, argv, nullptr, nullptr);
  if (argc < 5) return Fail(env, "BAD_ARG");
  bool ok = false;
  std::shared_ptr<Catalog> c = Lookup(env, argv[0], &ok);
  if (!ok) return nullptr;
  auto* op = new AsyncOp();
  op->cat = c;
  if (!GetUtf8(env, argv[1], &op->op)) { delete op; return Fail(env, "BAD_VALUE"); }
  if (napi_get_value_int32(env, argv[2], &op->token) != napi_ok) { delete op; return Fail(env, "BAD_ARG"); }
  if (!GetUtf8(env, argv[3], &op->arg)) { delete op; return Fail(env, "BAD_VALUE"); }
  if ((op->op == "exec" || op->op == "query") && !StatementAllowed(op->arg)) {
    delete op;
    return Fail(env, "NOT_ALLOWED");
  }
  bool isArr = false;
  napi_is_array(env, argv[4], &isArr);
  if (!isArr) { delete op; return Fail(env, "BAD_ARG"); }
  uint32_t plen = 0;
  napi_get_array_length(env, argv[4], &plen);
  op->params.reserve(plen);
  for (uint32_t i = 0; i < plen; i++) {
    napi_value item = nullptr;
    napi_get_element(env, argv[4], i, &item);
    SqlVal v;
    if (!ExtractValue(env, item, &v)) { delete op; return nullptr; }
    op->params.push_back(std::move(v));
  }
  napi_value promise = nullptr;
  if (napi_create_promise(env, &op->deferred, &promise) != napi_ok) {
    delete op;
    return Fail(env, "BAD_ARG");
  }
  napi_value resourceName = nullptr;
  napi_create_string_utf8(env, "hscatalog", NAPI_AUTO_LENGTH, &resourceName);
  if (napi_create_async_work(env, nullptr, resourceName, Execute, Complete, op, &op->work) != napi_ok) {
    delete op;
    return Fail(env, "BAD_ARG");
  }
  if (napi_queue_async_work(env, op->work) != napi_ok) {
    napi_value err = nullptr;
    napi_value msg = nullptr;
    napi_create_string_utf8(env, "NOT_QUEUED", NAPI_AUTO_LENGTH, &msg);
    napi_create_error(env, msg, msg, &err);
    napi_reject_deferred(env, op->deferred, err);
    napi_delete_async_work(env, op->work);
    delete op;
    return promise;
  }
  return promise;
}

void Prop(napi_env env, napi_value exports, const char* name, napi_callback cb) {
  napi_value fn = nullptr;
  napi_create_function(env, name, NAPI_AUTO_LENGTH, cb, nullptr, &fn);
  napi_set_named_property(env, exports, name, fn);
}

}  // namespace

extern "C" napi_value Init(napi_env env, napi_value exports) {
  Prop(env, exports, "version", Version);
  Prop(env, exports, "sourceId", SourceId);
  Prop(env, exports, "create", Create);
  Prop(env, exports, "asyncOp", AsyncOpEntry);
  return exports;
}

NAPI_MODULE(hscatalog, Init)
