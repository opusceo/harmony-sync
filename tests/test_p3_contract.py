"""H013.2 P3 contracts (source level, design §6): four separate claims, no success state, claims 3 and 4 never made, a pure model,
EN/CS texts with zh-CN pending, and only the production Index starts a manual backup."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"
BS_RAW = (ETS / "outbound/BackupStatus.ets").read_text(encoding="utf-8")


def code_only(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    return re.sub(r"(?m)^\s*//[^\n]*|(?<=[;{}])\s*//[^\n]*", " ", text)


BS = code_only(BS_RAW)
SUCCESS = re.compile(r"backed.?up|\bdone\b|\bcomplete(d)?\b|success|zálohováno|hotovo|dokončen|úspěš", re.I)


def test_the_model_is_pure():
    assert "import " not in BS, "BackupStatus must not import anything (no I/O, no platform)"
    for word in ("Date.now", "setTimeout", "console.", "CoreLog", "fileIo", "relationalStore", "socket"):
        assert word not in BS, word


def test_the_verdicts_hold_no_success_state():
    m = re.search(r"export type BackupVerdict = ([^;]+);", BS)
    verdicts = re.findall(r"'([a-z_]+)'", m.group(1))
    assert verdicts == ["offered_parts_handed_over", "offered_nothing_requested", "refused", "failed", "uncertain",
                        "partial_aborted", "interrupted"]
    for v in verdicts:
        assert not SUCCESS.search(v), v


def test_claims_three_and_four_can_never_be_made():
    assert re.search(r"export type NotClaimed = 'not_claimed';", BS)
    assert re.search(r"get peerConfirmed\(\):NotClaimed \{return NOT_CLAIMED;\}", BS)
    assert re.search(r"get independentlyVerified\(\):NotClaimed \{return NOT_CLAIMED;\}", BS)
    # no field stores them: they are constants of the model
    assert "peerConfirmed=" not in BS and "independentlyVerified=" not in BS


def test_served_maps_only_to_an_offer_never_to_a_backup():
    decide = BS[BS.index("private decide("):BS.index("encode():string")]
    served = re.findall(r"if\(f\.outcome==='served'\)\{verdict=([^;]+);\}", decide)
    assert served == ["f.requestsServed>0?'offered_parts_handed_over':'offered_nothing_requested'"]
    # claim 2 comes from the requests, claim 1 from the Index: neither from the other; 'no' only for a write never started (P3-M03)
    assert "const pub:ClaimValue=f.indexSent?'yes':(f.indexAttempted?'unknown':'no');" in decide
    assert "const hand:ClaimValue=f.requestsServed>0?'yes':(f.responsesAttempted>0?'unknown':'no');" in decide


def test_texts_en_cs_reviewed_zh_cn_pending_and_never_success():
    assert "const LOCALES:string[]=['en','cs'];" in BS
    assert "const LOCALES_PENDING:string[]=['zh-CN'];" in BS
    assert "'zh-CN':" not in BS and "'zh':" not in BS
    texts = re.findall(r"(?m)^  '[A-Z_]+':'([^']*)',$", BS_RAW)
    assert len(texts) == 36  # 18 keys in EN and in CS (P3-M02 VERDICT_UNCERTAIN_PAST, P3-M03 CLAIM_HANDED_AT_LEAST)
    for t in texts:
        assert not SUCCESS.search(t), t


def test_the_tables_are_never_handed_out():
    # P3-M04: no mutable table is exported; callers get copies
    for name in ("BACKUP_VERDICTS", "BACKUP_TEXTS", "BACKUP_TEXT_LOCALES"):
        assert name not in BS, name
    assert re.search(r"export function backupVerdicts\(\):BackupVerdict\[\] \{return VERDICTS\.slice\(\);\}", BS)
    assert not re.search(r"export (const|let|var) [A-Za-z_]+:[A-Za-z<>,\[\] ]*(\[\]|Record<)", BS), "an exported mutable table"


def test_only_production_index_starts_closed_beta_through_adapter():
    app = ROOT / "app"
    for p in app.rglob("*.ets"):
        if "/build/" in str(p) or "/oh_modules/" in str(p):
            continue
        text = p.read_text(encoding="utf-8")
        # P6: only the production Index page starts a backup, and only through the adapter; the lab UI never does
        if "/entry/" in str(p):
            assert "startBackup" not in text, p
        if "entry_prod" in str(p):
            if p.name != "Index.ets":
                assert "startBackup" not in text, p
            assert "BackupRun" not in text and "BackupCoordinator" not in text, p
    pb = code_only((ETS / "outbound/ProductionBackup.ets").read_text(encoding="utf-8"))
    assert "export const PRODUCTION_BACKUP_ENABLED: boolean = true;" in pb, "closed beta switch disabled"
    responder = code_only((ETS / "outbound/Responder.ets").read_text(encoding="utf-8"))
    assert "this.config.labRun !== true) {\n      this.decide('refused', 'PUBLICATION_DISABLED');" in responder
