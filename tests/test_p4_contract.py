"""H013.2 P4 contracts (source level, design §5, §7): startBackup in the core adapter only, production ports behind the closed beta switch, no automatic retry, one session per start, D9c (no timers, no
Date.now, no Worker in the coordinator), the catalog token on every catalog call of the Responder, F3 (no substring decides a
rejected pin), the atomic record, no logging, no UI change and no new grant."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"


def code_only(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    return re.sub(r"(?m)^\s*//[^\n]*|(?<=[;{}])\s*//[^\n]*", " ", text)


CO = code_only((ETS / "outbound/BackupCoordinator.ets").read_text(encoding="utf-8"))
RF = code_only((ETS / "outbound/BackupRecordFile.ets").read_text(encoding="utf-8"))
AD = code_only((ETS / "TrustedSyncAdapter.ets").read_text(encoding="utf-8"))
RS = code_only((ETS / "outbound/Responder.ets").read_text(encoding="utf-8"))


def test_no_automatic_retry_and_one_session_per_start():
    assert "export const AUTOMATIC_RETRY: boolean = false;" in CO
    assert CO.count("session.run()") == 1, "one start runs the session once"
    start = CO[CO.index("private async runOnce("):]
    assert not re.search(r"\b(while|for)\s*\(", start), "a loop around the session would be a retry"
    assert "  return c === 'network' || c === 'cancelled' || c === 'busy';" in CO, "a permanent class may be retried by hand"


def test_the_coordinator_keeps_d9c_and_logs_nothing():
    for word in ("setTimeout", "setInterval", "Date.now", "taskpool", "worker", "Worker", "CoreLog", "hilog", "console."):
        assert word not in CO, word
        assert word not in RF, word


def test_production_ports_only_behind_the_switch_and_the_responder_flag_stays():
    # P6: the factory passes ports through; the production ports exist only while PRODUCTION_BACKUP_ENABLED is on
    factory = AD[AD.index("static forAbility("):AD.index("private transition(")]
    assert "new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), dbName, config, configSource, backup, ownership, history)" in factory, factory
    nb = code_only((ETS / "outbound/NativeBackupPorts.ets").read_text(encoding="utf-8"))
    assert "if (!PRODUCTION_BACKUP_ENABLED) { return undefined; }" in nb, "production ports without the switch"
    pb = code_only((ETS / "outbound/ProductionBackup.ets").read_text(encoding="utf-8"))
    assert "export const PRODUCTION_BACKUP_ENABLED: boolean = true;" in pb
    assert "labRun: this.deps.enabled" in pb, "the Responder run permission must follow the switch"
    assert "return this.backupRefusal(CODE_BACKUP_DISABLED, 'permanent');" in AD
    assert "this.config.labRun !== true) {\n      this.decide('refused', 'PUBLICATION_DISABLED');" in RS


def test_every_catalog_call_of_the_responder_runs_under_the_session_token():
    calls = re.findall(r"catalog\.(boundItems|requestBudget|authorizeBlock|recordStagingState|discardGeneration)\(([^;]*?)\);", RS,
                       re.S)
    assert {c[0] for c in calls} == {"boundItems", "requestBudget", "authorizeBlock", "recordStagingState", "discardGeneration"}
    for name, args in calls:
        assert "catalogToken" in args, name


def test_f3_no_substring_decides_a_rejected_pin():
    classify = AD[AD.index("private classifyError("):AD.index("private isUncertainCode(")]
    for word in ("'pin'", "'certificate'", "'tls'"):
        assert word not in classify, word
    assert "err instanceof PeerTlsRejectedError" in classify
    session = code_only((ETS / "SyncSession.ets").read_text(encoding="utf-8"))
    assert "throw new PeerTlsRejectedError('PIN_MISMATCH')" in session and "throw new PeerTlsRejectedError('TLS_VERSION')" in session


def test_the_record_is_atomic_and_holds_no_path():
    write = RF[RF.index("async write("):RF.index("private async writeTemp(")]
    temp = RF[RF.index("private async writeTemp("):]
    assert "this.io.sync(" in temp, "the temporary record is not fsynced"
    assert write.index("this.writeTemp(") < write.index("this.io.rename(this.temp, this.path)") < write.index("this.io.syncDirectory(")
    assert "if (st.size === 0) { return ''; }" in RF, "an existing empty record must not read as missing (P3-M01)"


def test_the_ui_uses_only_the_adapter_and_the_grant_is_read_only():
    # P6: the UI never builds a coordinator; FILE_ACCESS_PERSIST is declared for the folder keeper, and no broader permission
    for p in (ROOT / "app/entry_prod").rglob("*"):
        if p.is_file() and p.suffix in (".ets", ".json5", ".json") and "/build/" not in str(p) and "/oh_modules/" not in str(p):
            text = p.read_text(encoding="utf-8")
            assert "BackupCoordinator" not in text and "ProductionBackupPorts" not in text, p
            for word in ("READ_MEDIA", "WRITE_MEDIA", "READ_WRITE_DOWNLOAD", "READ_WRITE_DOCUMENTS", "MANAGE_"):
                assert word not in text, (p, word)
    manifest = (ROOT / "app/entry_prod/src/main/module.json5").read_text(encoding="utf-8")
    assert sorted(re.findall(r'"name": "(ohos\.permission\.[A-Z_]+)"', manifest)) == [
        "ohos.permission.FILE_ACCESS_PERSIST", "ohos.permission.INTERNET"]


def test_p41_m03_only_a_failure_before_the_rename_is_certain():
    write = RF[RF.index("async write("):RF.index("private async writeTemp(")]
    certain = write.index("throw new BackupRecordWriteError(")
    assert certain < write.index("this.io.rename(this.temp, this.path)"), "a certain failure after the rename"
    # P51-M01: size and encoding are refused before any I/O; after the rename nothing is reported as certain
    rename = write.index("this.io.rename(this.temp, this.path)")
    assert write.count("BackupRecordWriteError") == 3 and write.rindex("BackupRecordWriteError") < rename
    assert write.index("throw new BackupRecordWriteError('size')") < write.index("this.io.")
    assert "e instanceof FsTimeoutError || FsBoundary.hasUncertain()" in write, "an expired budget before the rename is not uncertain"
    assert "return e instanceof BackupRecordWriteError ? 'failed' : 'uncertain';" in CO


def test_p41_m01_m02_the_lifecycle_ends_with_the_real_apis_each_step_confirmed():
    end = CO[CO.index("private async endLifecycle("):CO.index("private async refuseAndEnd(")]
    order = [end.index("lc.catalog.endSessionOperation(token)"), end.index("await lc.catalog.close()"), end.index("await session.release()")]
    assert order == sorted(order), "session operation, catalog close, lease: in this order"
    assert "if (!ended) { return await this.retain(lc, token); }" in end
    assert "catch (e) { return await this.retain(lc, 0); }" in end, "a failed catalog close must quarantine"
    assert "if (!released) { this.quarantined = true; this.retainedLifecycle = lc; this.retainedSession = session; }" in end
    assert "LifecycleLease.retainedCount() === before" in CO
    assert "export async function acquireBackupLifecycle(" in CO and "catalog(): SendCatalog" not in CO


def test_p41_m05_restart_required_excludes_a_manual_retry():
    assert "if (r.restartRequired) { r.manualRetry = false; }" in CO
    assert "r.manualRetry = manualRetryAllowed(c) && !r.restartRequired;" in AD
