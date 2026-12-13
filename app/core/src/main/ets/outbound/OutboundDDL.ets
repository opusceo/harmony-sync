/**
 * Outbound catalog schema of the approved H013 plan (H013-DATOVY-MODEL.md v1.2: 13 tables, 13 triggers; with the documented
 * extensions this file defines 20 tables and 42 triggers, see OUTBOUND_TABLES and OUTBOUND_TRIGGERS; audit F7).
 *
 * The approved statements are kept as they are, apart from their SQL comments. Two documented extensions
 * are added, because the recorded staging object and the explicit epoch are required by the task:
 *   D-EXT-1  manifests.epoch, so the generation identity is checkable in the row itself;
 *   D-EXT-2  staging_records, the recorded staging object a manifest file, a cleanup and a recovery are
 *            bound to. Without it an interrupted generation leaves no record of the copy it created, and a
 *            cleanup could not be bound to recorded objects.
 *
 * This module never touches the inbound schema and never reads or writes schema_version of the inbound
 * database. The version of this schema is its own key inside the outbound database.
 */
export const OUTBOUND_SCHEMA_VERSION_KEY:string='outbound_schema_version';
export const OUTBOUND_SCHEMA_VERSION:string='4';
/**
 * H013.2 P1 (D-EXT-3, schema version 2): generation_boot binds a generation to the boot id of the process that began it
 * (ProcessBoot). The table is written once, in the transaction that begins the generation, and is immutable; a generation can be
 * closed only with its binding. A version-1 catalog is migrated in place by adding exactly these objects (SendCatalog,
 * outboundGuard): its generations get no binding, so none of them is ever served.
 */
export const OUTBOUND_PREVIOUS_SCHEMA_VERSION:string='1';
export const OUTBOUND_V2_TABLES:string[]=["generation_boot"];
export const OUTBOUND_V2_TRIGGERS:string[]=[
  "tr_generation_boot_parent",
  "tr_generation_boot_no_update",
  "tr_generation_boot_no_delete",
  "tr_generation_close_boot",
];

/**
 * H013.2 P2 (D-EXT-4, schema version 3): production version vectors. version_state holds the persistent, strictly increasing epoch
 * of one (local device, folder) and the random identity of this catalog instance; generation_versions binds a closed generation to
 * the ONE epoch reserved for it; file_versions maps (device, folder, name, version value) to exactly one content key, append-only.
 * The epoch is reserved through the version anchor (VersionAnchor) before the transaction that writes it (SendCatalog.assignVersions).
 * P2-M02: every epoch and version value is at most MAX_EPOCH (VersionAnchor, 2^53-1) in these CHECKs too.
 * A version-1 or version-2 catalog is migrated in place by adding these objects; it gets no version state, so a catalog that already
 * recorded a manifest refuses every new version (version_state_lost) instead of starting its counters again.
 */
export const OUTBOUND_MIGRATABLE_SCHEMA_VERSIONS:string[]=['1','2','3'];
export const OUTBOUND_V3_TABLES:string[]=["version_state","generation_versions","file_versions"];
export const OUTBOUND_V3_TRIGGERS:string[]=[
  "tr_version_state_monotonic",
  "tr_version_state_no_delete",
  "tr_generation_versions_reserved",
  "tr_generation_versions_no_update",
  "tr_generation_versions_no_delete",
  "tr_file_versions_new",
  "tr_file_versions_no_update",
  "tr_file_versions_no_delete",
];

export const OUTBOUND_TABLES:string[]=[
  "schema_meta",
  "source_items",
  "source_generations",
  "generation_items",
  "manifests",
  "manifest_files",
  "manifest_blocks",
  "local_index_state",
  "publication_attempts",
  "served_blocks",
  "peer_index_identity",
  "peer_records_version",
  "backup_runs",
  "sessions",
  "backup_targets",
  "staging_records",
  "generation_boot",
  "version_state",
  "generation_versions",
  "file_versions",
];

export const OUTBOUND_TRIGGERS:string[]=[
  "tr_peer_identity_session",
  "tr_peer_version_session",
  "tr_served_session",
  "tr_publication_manifest",
  "tr_served_generation",
  "tr_manifest_blocks_no_update",
  "tr_manifest_blocks_no_delete",
  "tr_manifest_files_no_update",
  "tr_manifests_no_update",
  "tr_manifest_blocks_parent",
  "tr_peer_version_our_index",
  "tr_backup_target_identity",
  "tr_manifest_files_mvp_null",
  "tr_generation_state_transition",
  "tr_manifests_generation_closed",
  "tr_staging_record_parent",
  "tr_staging_record_verified_shape",
  "tr_staging_record_verified_shape_update",
  "tr_staging_record_identity",
  "tr_staging_record_no_delete",
  "tr_staging_record_transition",
  "tr_manifest_files_staging_link",
  "tr_generation_item_parent",
  "tr_generation_item_no_update",
  "tr_generation_item_no_delete",
  "tr_staging_record_binding",
  "tr_manifest_files_generation_item",
  "tr_manifests_item_count",
  "tr_manifests_header_immutable",
  "tr_generation_close_complete",
  "tr_generation_boot_parent",
  "tr_generation_boot_no_update",
  "tr_generation_boot_no_delete",
  "tr_generation_close_boot",
  "tr_version_state_monotonic",
  "tr_version_state_no_delete",
  "tr_generation_versions_reserved",
  "tr_generation_versions_no_update",
  "tr_generation_versions_no_delete",
  "tr_file_versions_new",
  "tr_file_versions_no_update",
  "tr_file_versions_no_delete",
];

export const OUTBOUND_DDL:string[]=[
  "CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS source_items (\n  item_key       TEXT PRIMARY KEY,\n  folder_id      TEXT NOT NULL,\n  name           TEXT NOT NULL,\n  kind           TEXT NOT NULL CHECK (kind IN ('document','media','file')),\n  source_uri     TEXT NOT NULL,\n  file_id        TEXT,\n  grant_id       TEXT,\n  grant_persisted INTEGER NOT NULL DEFAULT 0 CHECK (grant_persisted IN (0,1)),\n  available      INTEGER NOT NULL DEFAULT 1 CHECK (available IN (0,1)),\n  unavailable_reason TEXT,\n  last_seen_ms   INTEGER NOT NULL,\n  UNIQUE (folder_id, kind, source_uri, name)\n)",
  "CREATE TABLE IF NOT EXISTS source_generations (\n  generation_id  TEXT PRIMARY KEY,\n  epoch          INTEGER NOT NULL,\n  folder_id      TEXT NOT NULL,\n  root           TEXT NOT NULL,\n  grant_snapshot TEXT NOT NULL,\n  started_ms     INTEGER NOT NULL,\n  closed_ms      INTEGER,\n  state          TEXT NOT NULL CHECK (state IN ('open','closed','discarded')),\n  item_count     INTEGER NOT NULL CHECK (item_count >= 0)\n)",
  "CREATE TABLE IF NOT EXISTS manifests (\n  manifest_id    TEXT PRIMARY KEY,\n  folder_id      TEXT NOT NULL,\n  generation_id  TEXT NOT NULL,\n  epoch          INTEGER NOT NULL,\n  grant_id       TEXT,\n  serve_mode     TEXT NOT NULL CHECK (serve_mode IN ('staging','reverify')),\n  created_ms     INTEGER NOT NULL,\n  digest         BLOB NOT NULL CHECK (length(digest)=32),\n  file_count     INTEGER NOT NULL CHECK (file_count >= 0),\n  total_size     TEXT NOT NULL,\n  FOREIGN KEY (generation_id) REFERENCES source_generations(generation_id)\n)",
  "CREATE TABLE IF NOT EXISTS manifest_files (\n  manifest_id      TEXT NOT NULL,\n  name             TEXT NOT NULL,\n  source_item_key  TEXT NOT NULL,\n  origin           TEXT NOT NULL CHECK (origin IN ('staging','source')),\n  staged_sha256    BLOB CHECK (staged_sha256 IS NULL OR length(staged_sha256)=32),\n  size             TEXT NOT NULL,\n  block_size       INTEGER NOT NULL CHECK (block_size > 0),\n  modified_s       TEXT NOT NULL,\n  modified_ns      INTEGER NOT NULL DEFAULT 0,\n  modified_by      TEXT,\n  permissions      INTEGER,\n  deleted          INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0,1)),\n  version_json     TEXT NOT NULL,\n  sequence         TEXT NOT NULL,\n  symlink_target   TEXT NOT NULL DEFAULT '',\n  staging_path     TEXT,\n  logical_id       TEXT,\n  content_sha256   BLOB CHECK (content_sha256 IS NULL OR length(content_sha256)=32),\n  version_no       INTEGER CHECK (version_no IS NULL OR version_no > 0),\n  PRIMARY KEY (manifest_id, name),\n  FOREIGN KEY (manifest_id) REFERENCES manifests(manifest_id),\n  FOREIGN KEY (source_item_key) REFERENCES source_items(item_key)\n)",
  "CREATE TABLE IF NOT EXISTS manifest_blocks (\n  manifest_id TEXT NOT NULL,\n  name        TEXT NOT NULL,\n  idx         INTEGER NOT NULL CHECK (idx >= 0),\n  offset      TEXT NOT NULL,\n  size        INTEGER NOT NULL CHECK (size > 0),\n  hash        BLOB NOT NULL CHECK (length(hash)=32),\n  PRIMARY KEY (manifest_id, name, idx),\n  FOREIGN KEY (manifest_id, name) REFERENCES manifest_files(manifest_id, name)\n)",
  "CREATE TABLE IF NOT EXISTS local_index_state (\n  folder_id  TEXT PRIMARY KEY,\n  index_id   TEXT NOT NULL CHECK (index_id <> '0'),\n  sequence   TEXT NOT NULL,\n  epoch      INTEGER NOT NULL DEFAULT 0,\n  updated_ms INTEGER NOT NULL\n)",
  "CREATE TABLE IF NOT EXISTS publication_attempts (\n  attempt_id     INTEGER PRIMARY KEY,\n  folder_id      TEXT NOT NULL,\n  device_id      BLOB NOT NULL,\n  manifest_id    TEXT NOT NULL,\n  kind           TEXT NOT NULL CHECK (kind IN ('Index','IndexUpdate')),\n  sequence_from  TEXT NOT NULL,\n  sequence_to    TEXT NOT NULL,\n  started_ms     INTEGER NOT NULL,\n  outcome        TEXT NOT NULL CHECK (outcome IN ('attempted','sent','failed','uncertain')),\n  finished_ms    INTEGER,\n  session_id     INTEGER,\n  CHECK (outcome <> 'sent' OR finished_ms IS NOT NULL)\n)",
  "CREATE TABLE IF NOT EXISTS served_blocks (\n  serve_id     INTEGER PRIMARY KEY,\n  folder_id    TEXT NOT NULL,\n  device_id    BLOB NOT NULL,\n  name         TEXT NOT NULL,\n  manifest_id  TEXT NOT NULL,\n  block_no     INTEGER NOT NULL,\n  offset       TEXT NOT NULL,\n  size         INTEGER NOT NULL CHECK (size > 0),\n  hash         BLOB NOT NULL CHECK (length(hash)=32),\n  request_id   INTEGER NOT NULL,\n  session_id   INTEGER NOT NULL,\n  code         INTEGER NOT NULL CHECK (code IN (0,1,2,3)),\n  bytes        INTEGER NOT NULL CHECK (bytes >= 0),\n  verified     INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0,1)),\n  outcome      TEXT NOT NULL CHECK (outcome IN ('attempted','sent','failed','uncertain','cancelled_before_send')),\n  generation_id TEXT NOT NULL,\n  served_ms    INTEGER NOT NULL,\n  CHECK (outcome <> 'sent' OR verified = 1),\n  CHECK (outcome <> 'attempted' OR served_ms IS NOT NULL)\n)",
  "CREATE TABLE IF NOT EXISTS peer_index_identity (\n  evidence_id       INTEGER PRIMARY KEY,\n  folder_id         TEXT NOT NULL,\n  device_id         BLOB NOT NULL,\n  our_index_id      TEXT NOT NULL,\n  our_max_seq       TEXT NOT NULL,\n  peer_index_id     TEXT NOT NULL,\n  peer_max_seq      TEXT NOT NULL,\n  observed_ms       INTEGER NOT NULL,\n  session_id        INTEGER NOT NULL,\n  stale             INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0,1))\n)",
  "CREATE TABLE IF NOT EXISTS peer_records_version (\n  evidence_id      INTEGER PRIMARY KEY,\n  folder_id        TEXT NOT NULL,\n  device_id        BLOB NOT NULL,\n  name             TEXT NOT NULL,\n  version_json     TEXT NOT NULL,\n  peer_sequence    TEXT NOT NULL,\n  peer_index_id    TEXT NOT NULL,\n  our_index_id     TEXT NOT NULL,\n  observed_ms      INTEGER NOT NULL,\n  session_id       INTEGER NOT NULL,\n  stale            INTEGER NOT NULL DEFAULT 0 CHECK (stale IN (0,1))\n)",
  "CREATE TABLE IF NOT EXISTS backup_runs (\n  run_id        INTEGER PRIMARY KEY,\n  folder_id     TEXT NOT NULL,\n  generation_id TEXT,\n  manifest_id   TEXT,\n  state         TEXT NOT NULL CHECK (state IN ('scanning','manifesting','publishing','serving','quiescing','done','aborted','failed','blocked')),\n  serve_policy  TEXT NOT NULL DEFAULT 'deny_all' CHECK (serve_policy IN ('deny_all','manifest_only')),\n  block_reason  TEXT,\n  started_ms    INTEGER NOT NULL,\n  updated_ms    INTEGER NOT NULL,\n  CHECK (state <> 'blocked' OR block_reason IS NOT NULL),\n  CHECK (state IN ('scanning','manifesting') OR generation_id IS NOT NULL)\n)",
  "CREATE TABLE IF NOT EXISTS sessions (\n  session_id     INTEGER PRIMARY KEY,\n  folder_id      TEXT NOT NULL,\n  device_id      BLOB NOT NULL,\n  started_ms     INTEGER NOT NULL,\n  ended_ms       INTEGER,\n  close_reason   TEXT NOT NULL,\n  skipped_frames INTEGER NOT NULL DEFAULT 0,\n  skipped_bytes  INTEGER NOT NULL DEFAULT 0,\n  bytes_sent     TEXT NOT NULL DEFAULT '0',\n  requests_served INTEGER NOT NULL DEFAULT 0,\n  peer_index_id  TEXT,\n  peer_max_seq   TEXT\n)",
  "CREATE TABLE IF NOT EXISTS backup_targets (\n  target_id      INTEGER PRIMARY KEY,\n  device_id      BLOB NOT NULL CHECK (length(device_id) = 32),\n  short_id       TEXT NOT NULL,\n  cert_sha256    BLOB NOT NULL CHECK (length(cert_sha256) = 32),\n  folder_id      TEXT NOT NULL,\n  label          TEXT,\n  local_root     TEXT NOT NULL,\n  captured_ms    INTEGER NOT NULL,\n  source         TEXT NOT NULL CHECK (source IN ('inbound','manual')),\n  UNIQUE (device_id, folder_id)\n)",
  "CREATE TABLE IF NOT EXISTS staging_records (\n  record_id      INTEGER PRIMARY KEY,\n  generation_id  TEXT NOT NULL,\n  epoch          INTEGER NOT NULL,\n  folder_id      TEXT NOT NULL,\n  item_key       TEXT NOT NULL,\n  grant_id       TEXT NOT NULL,\n  manifest_id    TEXT,\n  staged_path    TEXT NOT NULL,\n  state          TEXT NOT NULL CHECK (state IN ('claimed','verified','abandoned','removed','missing','stale','uncertain')),\n  size           TEXT,\n  staged_sha256  BLOB CHECK (staged_sha256 IS NULL OR length(staged_sha256)=32),\n  block_count    INTEGER CHECK (block_count IS NULL OR block_count>=0),\n  detail         TEXT,\n  created_ms     INTEGER NOT NULL,\n  updated_ms     INTEGER NOT NULL,\n  UNIQUE (generation_id, item_key),\n  FOREIGN KEY (generation_id) REFERENCES source_generations(generation_id),\n  FOREIGN KEY (item_key) REFERENCES source_items(item_key)\n)",
  "CREATE TABLE IF NOT EXISTS generation_items (\n  generation_id TEXT NOT NULL,\n  item_key      TEXT NOT NULL,\n  folder_id     TEXT NOT NULL,\n  grant_id      TEXT NOT NULL,\n  source_uri    TEXT NOT NULL,\n  created_ms    INTEGER NOT NULL,\n  PRIMARY KEY (generation_id, item_key),\n  FOREIGN KEY (generation_id) REFERENCES source_generations(generation_id),\n  FOREIGN KEY (item_key) REFERENCES source_items(item_key)\n)",
  "CREATE TRIGGER IF NOT EXISTS tr_peer_identity_session\nBEFORE INSERT ON peer_index_identity\nWHEN NOT EXISTS (SELECT 1 FROM sessions WHERE session_id = NEW.session_id)\nBEGIN SELECT RAISE(ABORT, 'peer_index_identity: unknown session'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_peer_version_session\nBEFORE INSERT ON peer_records_version\nWHEN NOT EXISTS (SELECT 1 FROM sessions WHERE session_id = NEW.session_id)\nBEGIN SELECT RAISE(ABORT, 'peer_records_version: unknown session'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_served_session\nBEFORE INSERT ON served_blocks\nWHEN NOT EXISTS (SELECT 1 FROM sessions WHERE session_id = NEW.session_id)\nBEGIN SELECT RAISE(ABORT, 'served_blocks: unknown session'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_publication_manifest\nBEFORE INSERT ON publication_attempts\nWHEN NOT EXISTS (SELECT 1 FROM manifests WHERE manifest_id = NEW.manifest_id)\nBEGIN SELECT RAISE(ABORT, 'publication_attempts: unknown manifest'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_served_generation\nBEFORE INSERT ON served_blocks\nWHEN NOT EXISTS (SELECT 1 FROM source_generations WHERE generation_id = NEW.generation_id)\nBEGIN SELECT RAISE(ABORT, 'served_blocks: unknown generation'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_blocks_no_update\nBEFORE UPDATE ON manifest_blocks\nBEGIN SELECT RAISE(ABORT, 'manifest_blocks is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_blocks_no_delete\nBEFORE DELETE ON manifest_blocks\nBEGIN SELECT RAISE(ABORT, 'manifest_blocks is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_files_no_update\nBEFORE UPDATE ON manifest_files\nBEGIN SELECT RAISE(ABORT, 'manifest_files is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifests_no_update\nBEFORE UPDATE OF digest, generation_id, folder_id, epoch ON manifests\nBEGIN SELECT RAISE(ABORT, 'manifests header is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_blocks_parent\nBEFORE INSERT ON manifest_blocks\nWHEN NOT EXISTS (SELECT 1 FROM manifest_files\n                 WHERE manifest_id = NEW.manifest_id AND name = NEW.name)\nBEGIN SELECT RAISE(ABORT, 'manifest_blocks: unknown parent file'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_peer_version_our_index\nBEFORE INSERT ON peer_records_version\nWHEN NOT EXISTS (SELECT 1 FROM local_index_state l\n                 WHERE l.folder_id = NEW.folder_id AND l.index_id = NEW.our_index_id)\nBEGIN SELECT RAISE(ABORT, 'peer_records_version: our_index_id not current'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_backup_target_identity\nBEFORE UPDATE OF device_id, folder_id, cert_sha256, local_root ON backup_targets\nBEGIN SELECT RAISE(ABORT, 'backup_targets: identity is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_files_mvp_null\nBEFORE INSERT ON manifest_files\nWHEN NEW.logical_id IS NOT NULL OR NEW.content_sha256 IS NOT NULL OR NEW.version_no IS NOT NULL\nBEGIN SELECT RAISE(ABORT, 'manifest_files: append-only columns are NULL in MVP'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_state_transition\nBEFORE UPDATE ON source_generations\nWHEN NEW.generation_id IS NOT OLD.generation_id OR NEW.epoch IS NOT OLD.epoch OR NEW.folder_id IS NOT OLD.folder_id\n  OR NEW.root IS NOT OLD.root OR NEW.grant_snapshot IS NOT OLD.grant_snapshot OR NEW.started_ms IS NOT OLD.started_ms\n  OR NEW.item_count IS NOT OLD.item_count\n  OR NOT ((OLD.state='open' AND NEW.state IN ('closed','discarded')) OR (OLD.state='closed' AND NEW.state='discarded'))\nBEGIN SELECT RAISE(ABORT, 'source_generations: illegal transition or identity change'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifests_generation_closed\nBEFORE INSERT ON manifests\nWHEN NOT EXISTS (SELECT 1 FROM source_generations g\n                 WHERE g.generation_id=NEW.generation_id AND g.state='closed'\n                   AND g.folder_id=NEW.folder_id AND g.epoch=NEW.epoch)\nBEGIN SELECT RAISE(ABORT, 'manifests: generation is not closed or does not match'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_parent\nBEFORE INSERT ON staging_records\nWHEN NOT EXISTS (SELECT 1 FROM source_generations g JOIN source_items i ON i.item_key=NEW.item_key\n                 WHERE g.generation_id=NEW.generation_id AND g.epoch=NEW.epoch AND g.folder_id=NEW.folder_id\n                   AND i.folder_id=NEW.folder_id AND i.grant_id=NEW.grant_id)\nBEGIN SELECT RAISE(ABORT, 'staging_records: unknown generation, item or grant'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_verified_shape\nBEFORE INSERT ON staging_records\nWHEN NEW.state='verified' AND (NEW.size IS NULL OR NEW.staged_sha256 IS NULL OR NEW.block_count IS NULL)\nBEGIN SELECT RAISE(ABORT, 'staging_records: verified record without verified content'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_verified_shape_update\nBEFORE UPDATE ON staging_records\nWHEN NEW.state='verified' AND (NEW.size IS NULL OR NEW.staged_sha256 IS NULL OR NEW.block_count IS NULL)\nBEGIN SELECT RAISE(ABORT, 'staging_records: verified record without verified content'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_identity\nBEFORE UPDATE ON staging_records\nWHEN NEW.record_id IS NOT OLD.record_id OR NEW.generation_id IS NOT OLD.generation_id OR NEW.epoch IS NOT OLD.epoch\n  OR NEW.folder_id IS NOT OLD.folder_id OR NEW.item_key IS NOT OLD.item_key OR NEW.grant_id IS NOT OLD.grant_id\n  OR NEW.staged_path IS NOT OLD.staged_path OR NEW.created_ms IS NOT OLD.created_ms\n  OR (OLD.manifest_id IS NOT NULL AND NEW.manifest_id IS NOT OLD.manifest_id)\n  OR (OLD.state='verified' AND (NEW.size IS NOT OLD.size OR NEW.staged_sha256 IS NOT OLD.staged_sha256\n      OR NEW.block_count IS NOT OLD.block_count))\nBEGIN SELECT RAISE(ABORT, 'staging_records: immutable identity or verified content'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_no_delete\nBEFORE DELETE ON staging_records\nBEGIN SELECT RAISE(ABORT, 'staging_records is immutable evidence'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_transition\nBEFORE UPDATE ON staging_records\nWHEN NOT (\n     (OLD.state='claimed'   AND NEW.state IN ('verified','abandoned','removed','uncertain'))\n  OR (OLD.state='verified'  AND NEW.state IN ('removed','missing','stale','uncertain','verified'))\n  OR (OLD.state='abandoned' AND NEW.state IN ('removed','uncertain'))\n  OR (OLD.state='uncertain' AND NEW.state IN ('removed','missing','stale','uncertain'))\n)\nBEGIN SELECT RAISE(ABORT, 'staging_records: illegal state transition'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_files_staging_link\nBEFORE INSERT ON manifest_files\nWHEN (NEW.origin='staging' AND NOT EXISTS (\n        SELECT 1 FROM staging_records s JOIN manifests m ON m.manifest_id=NEW.manifest_id\n        WHERE s.generation_id=m.generation_id AND s.item_key=NEW.source_item_key\n          AND s.state='verified' AND s.staged_path=NEW.staging_path\n          AND s.staged_sha256=NEW.staged_sha256 AND s.size=NEW.size))\n  OR (NEW.origin='source' AND (NEW.staging_path IS NOT NULL OR NEW.staged_sha256 IS NOT NULL))\nBEGIN SELECT RAISE(ABORT, 'manifest_files: staging record mismatch'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_item_parent\nBEFORE INSERT ON generation_items\nWHEN NOT EXISTS (SELECT 1 FROM source_generations g JOIN source_items i ON i.item_key=NEW.item_key\n                 WHERE g.generation_id=NEW.generation_id AND g.folder_id=NEW.folder_id\n                   AND i.folder_id=NEW.folder_id AND i.grant_id=NEW.grant_id AND i.source_uri=NEW.source_uri)\nBEGIN SELECT RAISE(ABORT, 'generation_items: unknown generation, item or grant'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_item_no_update\nBEFORE UPDATE ON generation_items\nBEGIN SELECT RAISE(ABORT, 'generation_items is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_item_no_delete\nBEFORE DELETE ON generation_items\nBEGIN SELECT RAISE(ABORT, 'generation_items is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_staging_record_binding\nBEFORE INSERT ON staging_records\nWHEN NOT EXISTS (SELECT 1 FROM generation_items b\n                 WHERE b.generation_id=NEW.generation_id AND b.item_key=NEW.item_key\n                   AND b.folder_id=NEW.folder_id AND b.grant_id=NEW.grant_id)\nBEGIN SELECT RAISE(ABORT, 'staging_records: the item is not bound to this generation with this grant'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifest_files_generation_item\nBEFORE INSERT ON manifest_files\nWHEN NOT EXISTS (SELECT 1 FROM manifests m JOIN generation_items b\n                   ON b.generation_id=m.generation_id AND b.item_key=NEW.source_item_key\n                 WHERE m.manifest_id=NEW.manifest_id)\nBEGIN SELECT RAISE(ABORT, 'manifest_files: the item is not bound to the generation of this manifest'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifests_item_count\nBEFORE INSERT ON manifests\nWHEN NEW.file_count <> (SELECT count(*) FROM generation_items WHERE generation_id=NEW.generation_id)\nBEGIN SELECT RAISE(ABORT, 'manifests: the file count is not the item count of the generation'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_manifests_header_immutable\nBEFORE UPDATE ON manifests\nBEGIN SELECT RAISE(ABORT, 'manifests is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_close_complete\nBEFORE UPDATE ON source_generations\nWHEN NEW.state='closed' AND (SELECT count(*) FROM generation_items WHERE generation_id=NEW.generation_id) <> NEW.item_count\nBEGIN SELECT RAISE(ABORT, 'source_generations: the bound item count is not the item count of the generation'); END",
  "CREATE TABLE IF NOT EXISTS generation_boot (\n  generation_id TEXT PRIMARY KEY,\n  boot_id       TEXT NOT NULL CHECK (length(boot_id)=32 AND boot_id NOT GLOB '*[^0-9a-f]*'),\n  FOREIGN KEY (generation_id) REFERENCES source_generations(generation_id)\n)",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_boot_parent\nBEFORE INSERT ON generation_boot\nWHEN NOT EXISTS (SELECT 1 FROM source_generations g WHERE g.generation_id=NEW.generation_id AND g.state='open')\nBEGIN SELECT RAISE(ABORT, 'generation_boot: the generation is unknown or not open'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_boot_no_update\nBEFORE UPDATE ON generation_boot\nBEGIN SELECT RAISE(ABORT, 'generation_boot is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_boot_no_delete\nBEFORE DELETE ON generation_boot\nBEGIN SELECT RAISE(ABORT, 'generation_boot is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_close_boot\nBEFORE UPDATE ON source_generations\nWHEN NEW.state='closed' AND NOT EXISTS (SELECT 1 FROM generation_boot WHERE generation_id=NEW.generation_id)\nBEGIN SELECT RAISE(ABORT, 'source_generations: a generation without a process binding cannot be closed'); END",
  "CREATE TABLE IF NOT EXISTS version_state (\n  local_device BLOB NOT NULL CHECK (length(local_device)=32),\n  folder_id    TEXT NOT NULL,\n  short_id     TEXT NOT NULL,\n  instance_id  TEXT NOT NULL CHECK (length(instance_id)=32 AND instance_id NOT GLOB '*[^0-9a-f]*'),\n  last_epoch   INTEGER NOT NULL CHECK (last_epoch >= 1 AND last_epoch <= 9007199254740991),\n  updated_ms   INTEGER NOT NULL,\n  PRIMARY KEY (local_device, folder_id)\n)",
  "CREATE TABLE IF NOT EXISTS generation_versions (\n  generation_id TEXT PRIMARY KEY,\n  local_device  BLOB NOT NULL CHECK (length(local_device)=32),\n  folder_id     TEXT NOT NULL,\n  epoch         INTEGER NOT NULL CHECK (epoch >= 1 AND epoch <= 9007199254740991),\n  UNIQUE (local_device, folder_id, epoch),\n  FOREIGN KEY (generation_id) REFERENCES source_generations(generation_id)\n)",
  "CREATE TABLE IF NOT EXISTS file_versions (\n  local_device  BLOB NOT NULL CHECK (length(local_device)=32),\n  folder_id     TEXT NOT NULL,\n  name          TEXT NOT NULL,\n  value         INTEGER NOT NULL CHECK (value >= 1 AND value <= 9007199254740991),\n  content_key   TEXT NOT NULL CHECK (length(content_key)=64 AND content_key NOT GLOB '*[^0-9a-f]*'),\n  generation_id TEXT NOT NULL,\n  PRIMARY KEY (local_device, folder_id, name, value),\n  FOREIGN KEY (generation_id) REFERENCES generation_versions(generation_id)\n)",
  "CREATE TRIGGER IF NOT EXISTS tr_version_state_monotonic\nBEFORE UPDATE ON version_state\nWHEN NEW.last_epoch <= OLD.last_epoch OR NEW.local_device <> OLD.local_device OR NEW.folder_id <> OLD.folder_id\n  OR NEW.short_id <> OLD.short_id OR NEW.instance_id <> OLD.instance_id\nBEGIN SELECT RAISE(ABORT, 'version_state: only the epoch changes, and it only increases'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_version_state_no_delete\nBEFORE DELETE ON version_state\nBEGIN SELECT RAISE(ABORT, 'version_state is never deleted'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_versions_reserved\nBEFORE INSERT ON generation_versions\nWHEN NOT EXISTS (SELECT 1 FROM version_state s WHERE s.local_device=NEW.local_device AND s.folder_id=NEW.folder_id AND s.last_epoch=NEW.epoch)\n  OR NOT EXISTS (SELECT 1 FROM source_generations g WHERE g.generation_id=NEW.generation_id AND g.folder_id=NEW.folder_id AND g.state='closed')\nBEGIN SELECT RAISE(ABORT, 'generation_versions: only a closed generation, only with the epoch just reserved'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_versions_no_update\nBEFORE UPDATE ON generation_versions\nBEGIN SELECT RAISE(ABORT, 'generation_versions is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_generation_versions_no_delete\nBEFORE DELETE ON generation_versions\nBEGIN SELECT RAISE(ABORT, 'generation_versions is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_file_versions_new\nBEFORE INSERT ON file_versions\nWHEN NOT EXISTS (SELECT 1 FROM generation_versions v WHERE v.generation_id=NEW.generation_id AND v.local_device=NEW.local_device\n                   AND v.folder_id=NEW.folder_id AND v.epoch=NEW.value)\n  OR NOT EXISTS (SELECT 1 FROM version_state s WHERE s.local_device=NEW.local_device AND s.folder_id=NEW.folder_id AND s.last_epoch=NEW.value)\n  OR EXISTS (SELECT 1 FROM file_versions f WHERE f.local_device=NEW.local_device AND f.folder_id=NEW.folder_id AND f.name=NEW.name\n               AND f.value>=NEW.value)\nBEGIN SELECT RAISE(ABORT, 'file_versions: a new version is the epoch just reserved and exceeds every earlier version of the name'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_file_versions_no_update\nBEFORE UPDATE ON file_versions\nBEGIN SELECT RAISE(ABORT, 'file_versions is immutable'); END",
  "CREATE TRIGGER IF NOT EXISTS tr_file_versions_no_delete\nBEFORE DELETE ON file_versions\nBEGIN SELECT RAISE(ABORT, 'file_versions is immutable'); END",
];
