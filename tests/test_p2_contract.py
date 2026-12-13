"""H013.2 P2 contracts (source level): production versions are decided by the catalog alone, reserved durably before any Index,
never derived from the lab VersionLedger or from any delivery confirmation, and refused as VERSION_STATE_LOST when unprovable."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"


def src(rel: str) -> str:
    return (ETS / rel).read_text(encoding="utf-8")


def code_only(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    return re.sub(r"//[^\n]*", " ", text)


def method(text: str, signature: str) -> str:
    """The body of one method: from its signature to the next member at the same indentation."""
    start = text.index(signature)
    nxt = re.search(r"\n  (?:private |static |async |/\*\*)", text[start + len(signature):])
    return text[start: start + len(signature) + (nxt.start() if nxt else len(text))]


SC = code_only(src("outbound/SendCatalog.ets"))
ANCHOR = code_only(src("outbound/VersionAnchor.ets"))
DDL = src("outbound/OutboundDDL.ets")
ASSIGN = method(SC, "async assignVersions(")
GATE = method(SC, "private async versionGate(")
REQUIRE = method(SC, "private async requireAssignedVersions(")


def test_schema_three_adds_exactly_the_version_objects():
    assert "OUTBOUND_SCHEMA_VERSION:string='4'" in DDL
    for name in ["version_state", "generation_versions", "file_versions", "tr_version_state_monotonic", "tr_version_state_no_delete",
                 "tr_generation_versions_reserved", "tr_generation_versions_no_update", "tr_generation_versions_no_delete",
                 "tr_file_versions_new", "tr_file_versions_no_update", "tr_file_versions_no_delete"]:
        assert DDL.count('"' + name + '"') == 2, name  # in its object list and in the V3 list


def test_production_versions_never_come_from_the_lab_ledger_or_from_delivery():
    for text in (SC, ANCHOR, code_only(src("outbound/ManifestBuilder.ets")), code_only(src("outbound/Responder.ets"))):
        assert "VersionLedger" not in text and "versionOf(" not in text
    for body in (ASSIGN, GATE, REQUIRE):
        for table in ("served_blocks", "publication_attempts", "peer_records_version", "peer_index_identity", "sessions"):
            assert table not in body, table


def test_reservation_is_durable_before_the_versions_and_committed_after_them():
    reserved = ASSIGN.index("phase='reserved'")
    write_reserved = ASSIGN.index("await this.anchor.write(", reserved)
    tx = ASSIGN.index("INSERT INTO generation_versions")
    committed = ASSIGN.index("phase='committed'")
    write_committed = ASSIGN.index("await this.anchor.write(", committed)
    assert write_reserved < tx < write_committed
    # the anchor is written through FsBoundary: temporary file, fsync, rename, fsync of the directory
    write = method(ANCHOR, "async write(")
    assert write.index("this.io.sync(") < write.index("this.io.rename(") < write.index("this.io.syncDirectory(")
    assert re.search(r"fileIo\.[a-z]\w*\(", write) is None  # no direct platform call (types and OpenMode only)


def test_publication_proves_the_versions_before_any_index():
    budget = method(SC, "async requestBudget(")
    assert "await this.versionGate(token,g,localDevice,checkpoint);" in budget
    assert budget.index("await this.versionGate(") < budget.index("return new RequestBudget(")
    responder = code_only(src("outbound/Responder.ets"))
    # H013.2 P4 (P2-M03): the budget is asked for under the session operation the caller holds
    assert "inp.catalog.requestBudget(g, inp.catalogToken, this.config.localDevice," in responder
    # the order at run time (refused before the transport, no Index) is the behavioural check p2-version-gate of test_responder


def test_disagreement_of_catalog_and_anchor_is_version_state_lost():
    assert "export const VERSION_STATE_LOST:string='version_state_lost';" in SC
    for why in ("the anchor holds versions the catalog does not", "the catalog holds versions the anchor does not",
                "the anchor belongs to another catalog", "the catalog is not the state the anchor committed",
                "the catalog recorded manifests of this folder but holds no version state"):
        assert "versionLost('" + why + "')" in ASSIGN, why
    assert "refuseBlock(BLOCK_VERSION_STATE_LOST)" in GATE
    # a corrupt anchor is never repaired or ignored
    assert "AnchorCorruptError" in method(SC, "private async anchorEntries(")


def test_record_manifest_accepts_only_the_assigned_versions():
    record = method(SC, "async recordManifest(")
    assert "await this.requireAssignedVersions(tx,manifest.generationId,manifest.folderId,files,contentKeys,checkpoint);" in record
    assert record.index("requireAssignedVersions(") < record.index("INSERT INTO manifests")
    assert "file.versionJson===versionJsonOf(shortId,value)" in REQUIRE


def test_the_anchor_logs_nothing_and_decides_no_deadline():
    assert "CoreLog" not in ANCHOR and "console." not in ANCHOR and "hilog" not in ANCHOR
    assert "setTimeout" not in ANCHOR and "Date.now" not in ANCHOR
