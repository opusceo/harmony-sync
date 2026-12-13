"""H013.2 P5 contracts: the user-selected folder grant (design §4). Source-level only; behaviour is in experiments/P5."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"


def code_only(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


FG = code_only((ETS / "outbound/FolderGrant.ets").read_text(encoding="utf-8"))
GN = code_only((ETS / "outbound/FolderGeneration.ets").read_text(encoding="utf-8"))
NF = code_only((ETS / "outbound/NativeFolderGrant.ets").read_text(encoding="utf-8"))
AD = code_only((ETS / "TrustedSyncAdapter.ets").read_text(encoding="utf-8"))
P5 = (FG, GN, NF)


def test_nothing_is_deleted_and_a_grant_is_given_up_only_on_a_confirmed_request():
    for text in P5:
        for word in ("unlink", "rmdir", "rmdirSync", "unlinkSync", "deactivatePermission", "moveFile", "rename("):
            assert word not in text, word
    # P6 G1/G3: one revocation site, inside the bounded calls; the keeper revokes only from the two confirmed forget paths
    assert "revokePermission" not in GN and "revokePermission" not in NF
    assert FG.count("fileShare.revokePermission(") == 1
    calls = FG[FG.index("export class BoundedGrantCalls"):FG.index("function isUncertain(")]
    assert "fileShare.revokePermission(readPolicy(uri))" in calls
    assert FG.count("this.platform.revoke(") == 1 and FG.count("this.revokeConfirmed(") == 2
    for name in ("forgetKnown", "forgetCurrent"):
        head = FG[FG.index("  async " + name + "(confirmedByUser: boolean)"):]
        head = head[:head.index("this.owned<")]
        assert "if (confirmedByUser !== true) { throw new FolderRefusedError(CODE_USER_CONFIRMATION_REQUIRED); }" in head, name
    rc = FG[FG.index("private async revokeConfirmed("):FG.index("private async forgetKnownOnce(")]
    assert "answer.length === 1 && answer[0] === false" in rc, "a revocation counts only when the platform confirms [false]"
    for name in ("chooseOnce", "verify", "status", "pruned"):
        i = FG.find("async " + name + "(")
        if i >= 0:
            body = FG[i:FG.index("\n  }\n", i)]
            assert "revoke" not in body, name


def test_no_logging_no_timer_no_wall_clock():
    for text in P5:
        for word in ("CoreLog", "hilog", "console.", "setTimeout", "setInterval", "Date.now", "taskpool", "Worker"):
            assert word not in text, word


def test_one_folder_by_the_system_picker_and_no_broad_storage_permission():
    assert "opts.selectMode = picker.DocumentSelectMode.FOLDER;" in NF
    assert "opts.maxSelectNumber = 1;" in NF
    assert "uris.length !== 1" in NF
    for word in ("READ_MEDIA", "WRITE_MEDIA", "READ_WRITE_DOWNLOAD", "READ_WRITE_DOCUMENTS", "photoAccessHelper", "MANAGE_"):
        assert word not in NF and word not in GN, word
    # only READ grants
    for text in (FG, NF, GN):
        assert "WRITE_MODE" not in text
    assert "OperationMode.READ_MODE" in FG


def test_a_grant_is_recorded_only_after_the_platform_confirmed_it():
    choose = FG[FG.index("private async chooseOnce("):FG.index("async state(")]
    # P5.1-M01: the URI is first only KNOWN (the current folder unchanged), then persisted and confirmed, then current
    assert "tracked = new FolderGrantState(before.current, known);" in choose
    assert (choose.index("await this.write(tracked);") < choose.index("this.platform.persist(uri as string)")
            < choose.index("this.platform.check(uri as string)") < choose.index("new VerifiedFolder(uri, grantId)"))
    assert "if (!heldExactly(answer)) { throw new FolderRefusedError(CODE_GRANT_NOT_PERSISTED); }" in choose
    assert "return Array.isArray(answer) && answer.length === 1 && answer[0] === true;" in FG


def test_every_start_verifies_the_grant_before_any_generation_work():
    body = GN[GN.index("export async function prepareFolderGeneration("):]
    assert body.index("await input.keeper.verify()") < body.index("candidatesOf(") < body.index("beginGeneration(")
    verify = FG[FG.index("async verify("):]
    assert verify.count("this.platform.check(f.uri)") == 2 and "this.platform.activate(f.uri)" in verify
    assert "grant: { grantId: folder.grantId, kind: 'uri' }" in GN, "the files must be read through their URI grant"


def test_limits_are_the_core_limits():
    assert "entries.length > MAX_SOURCE_FILES" in GN
    assert "input.platform.list(folder.uri, MAX_SOURCE_FILES)" in GN
    assert "new SourceScanner(input.authorization).scan(candidates, DEFAULT_BLOCK_SIZE, (): void => { stopIfCancelled(input); })" in GN
    assert "total > MAX_SOURCE_BYTES" in GN


def test_p6_production_uses_the_keeper_and_the_ports_only_behind_the_switch():
    factory = AD[AD.index("static forAbility("):AD.index("private transition(")]
    assert "new TrustedSyncAdapter(new NativeAdapterPlatform(ctx), dbName, config, configSource, backup, ownership, history)" in factory
    ability = (ROOT / "app/entry_prod/src/main/ets/entryability/EntryAbility.ets").read_text(encoding="utf-8")
    assert "productionBackupPorts(this.context, configSource, keeper, folderPlatform, info.versionName)" in ability
    assert "PRODUCTION_BACKUP_ENABLED = true" not in ability
    index = (ROOT / "app/entry_prod/src/main/ets/pages/Index.ets").read_text(encoding="utf-8")
    # the UI forgets grants only after its confirmation dialog; it never passes a variable or a negated confirmation
    assert index.count("k.forgetKnown(true)") == 1 and index.count("k.forgetCurrent(true)") == 1
    screen = (ROOT / "app/entry_prod/src/main/ets/pages/BackupScreen.ets").read_text(encoding="utf-8")
    assert "() => { this.onForgetKnown(); });" in screen and "() => { this.onForgetCurrent(); });" in screen
    assert screen.count("this.confirm(") == 2
    for p in (ROOT / "app/entry_prod").rglob("*.ets"):
        if "/build/" not in str(p):
            text = p.read_text(encoding="utf-8")
            assert "revokePermission" not in text and "persistPermission" not in text and "fileShare" not in text, p


# ---------- P5.1 ----------
def test_p51_native_listing_is_bounded_and_inside_the_d9a_budgets():
    assert "listFolderEntries(new FsBoundary(), new fileUri.FileUri(uri).path, limit)" in NF
    lister = FG[FG.index("export async function listFolderEntries("):FG.index("export class FolderGrantKeeper")]
    assert "await io.list(path, limit + 1)" in lister and "await io.lstat(path + '/' + name)" in lister
    entry = lister.index("await io.lstat(path + '/' + name)")
    assert lister.index("names.length > limit") < entry
    # P51-M02 the name is checked before it reaches a path; P51-M03 the folder itself is lstat'ed first and must not be a link
    assert lister.index("if (!plainName(name))") < entry
    assert lister.index("await io.lstat(path)") < lister.index("await io.list(") and "self.isSymbolicLink()" in lister
    for text in (FG, NF, GN):
        assert "fileIo.listFile" not in text and "fileIo.lstat" not in text and "fileIo.stat(" not in text


def test_p51_a_choice_holds_the_session_lease_and_never_revokes():
    choose = FG[FG.index("  async choose("):FG.index("private async endOwnership(")]
    assert "this.owned<FolderChoice>((): Promise<FolderChoice> => this.chooseOnce())" in choose
    assert choose.index("lease = await this.ownership();") < choose.index("result = await work();")
    assert "LifecycleLease.hasRetained()" in choose
    assert FG.count("this.owned<") == 4, "choose, forgetKnown, forgetCurrent and direct verify hold the session lease"
    assert "this.owned<VerifiedFolder>((): Promise<VerifiedFolder> => this.verifyOnce())" in FG
    assert "KNOWN_MAX" in FG and "CODE_GRANT_HISTORY_FULL" in FG


def test_p51_preparation_is_cancellable_and_honest():
    assert "cancelled?: () => boolean;" in GN
    assert GN.count("stopIfCancelled(input);") >= 7
    assert "hashPass(handle, d.size, { onBlock: onBlock, checkpoint: checkpoint })" in GN
    assert "FsBoundary.hasUncertain() ? CODE_CANCEL_UNCERTAIN : CODE_CANCELLED" in GN
    co = code_only((ETS / "outbound/BackupCoordinator.ets").read_text(encoding="utf-8"))
    assert "this.ports.prepare(lc, config, (): boolean => this.cancelReason !== '', ticket)" in co
