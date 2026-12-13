"""H013.2 P6 contracts: P51-M01..M05 and the closed beta integration. Behaviour is in experiments/P5 and P6."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"


def code_only(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


FG = code_only((ETS / "outbound/FolderGrant.ets").read_text(encoding="utf-8"))
RF = code_only((ETS / "outbound/BackupRecordFile.ets").read_text(encoding="utf-8"))
NF = code_only((ETS / "outbound/NativeFolderGrant.ets").read_text(encoding="utf-8"))
SA = code_only((ETS / "outbound/SandboxAuthorization.ets").read_text(encoding="utf-8"))
PB = code_only((ETS / "outbound/ProductionBackup.ets").read_text(encoding="utf-8"))
NB = code_only((ETS / "outbound/NativeBackupPorts.ets").read_text(encoding="utf-8"))
VM = (ROOT / "app/entry_prod/src/main/ets/model/BackupViewModel.ets").read_text(encoding="utf-8")


def test_m01_the_writer_and_the_reader_share_one_utf8_limit():
    assert "export const BACKUP_RECORD_MAX_BYTES: number = 65536;" in RF
    write = RF[RF.index("async write("):RF.index("private async writeTemp(")]
    assert "utf8Length(text)" in write and "size > RECORD_MAX" in write
    assert "text.length" not in write, "a UTF-16 length is not the stored size"
    assert "utf8Length(text)" in FG[FG.index("export function encodeFolderGrant("):FG.index("export function parseFolderGrant(")]
    assert "utf8Length(text)" in FG[FG.index("export function parseFolderGrant("):]
    choose = FG[FG.index("private async chooseOnce("):]
    # the final record (with a placeholder id of the final length) is encoded before anything is written or persisted
    final = choose.index("encodeFolderGrant(new FolderGrantState(new VerifiedFolder(uri, '0'.repeat(32)), finalKnown));")
    assert final < choose.index("await this.write(tracked);") < choose.index("this.platform.persist(uri as string)")


def test_m04_every_filesharecall_runs_inside_a_budget():
    for text in (FG, NF, SA):
        for m in re.finditer(r"fileShare\.(\w+)\(", text):
            before = text[max(0, m.start() - 160):m.start()]
            assert ".run<" in before or "grantIo.run(" in before, m.group(0)
    assert "fileShare." not in NF, "the native platform goes through BoundedGrantCalls"
    assert "function isUncertain(e: Object): boolean {" in FG
    assert "e instanceof FsTimeoutError || FsBoundary.hasUncertain()" in FG
    assert "e instanceof FolderRefusedError && (e as FolderRefusedError).uncertain" in FG
    st = FG[FG.index("  async status("):]
    assert "FsBoundary.hasUncertain()" in st[:st.index("\n  }\n")]


def test_m04_the_picker_has_no_deadline_but_runs_under_the_lease():
    # the picker is an interactive dialog: no deadline (a user may take minutes); the keeper holds the session lease meanwhile
    assert "new picker.DocumentViewPicker(this.ctx).select(opts)" in NF
    assert ".run<" not in NF[NF.index("DocumentViewPicker"):NF.index("async persist(")]
    choose = FG[FG.index("private async chooseOnce("):]
    assert "this.platform.pickFolder()" in choose


def test_closed_beta_switch_and_no_logging_in_the_new_production_files():
    assert "export const PRODUCTION_BACKUP_ENABLED: boolean = true;" in PB
    assert "if (!PRODUCTION_BACKUP_ENABLED) { return undefined; }" in NB
    for text in (PB, NB, VM):
        for word in ("CoreLog", "hilog", "console.", "setTimeout", "setInterval", "Date.now", "taskpool", "Worker"):
            assert word not in text, word


def test_m05_the_view_never_shows_a_request_as_a_result():
    assert "return i.cancelRequested ? 'backup_phase_cancelling' : 'backup_phase_running';" in VM
    assert VM.index("if (i.running)") < VM.index("case 'cancelled':")
    assert "import " not in code_only(VM), "the view model must stay pure"
    for word in ("backed_up", "phase_done", "phase_complete", "phase_success"):
        assert word not in VM, word
