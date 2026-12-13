"""H013.2 P1 contracts (source level): one boot id per process, the process binding of a generation, schema 2, FsBoundary on D9a."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ETS = ROOT / "app/core/src/main/ets"


def src(rel: str) -> str:
    return (ETS / rel).read_text(encoding="utf-8")


def code_only(text: str) -> str:
    text = re.sub(r"/\*[\s\S]*?\*/", " ", text)
    return re.sub(r"//[^\n]*", " ", text)


def all_app_sources():
    for p in (ROOT / "app").rglob("*.ets"):
        if "/build/" in str(p) or "/oh_modules/" in str(p):
            continue
        yield p


def test_boot_id_is_drawn_once_per_process_and_used_only_by_the_catalog_open():
    boot = code_only(src("outbound/ProcessBoot.ets"))
    # one cached promise at module level; the draw runs only when nothing is cached yet
    assert re.search(r"let shared\s*:\s*Promise<string>\s*\|\s*null\s*=\s*null", boot)
    assert "if (shared === null) { shared = draw(); }" in boot
    calls = []
    for p in all_app_sources():
        if p.name == "ProcessBoot.ets":
            continue
        n = code_only(p.read_text(encoding="utf-8")).count("processBootId(")
        if n:
            calls.append((p.name, n))
    assert calls == [("SendCatalog.ets", 1)], calls


def test_generation_binding_is_written_with_the_generation_and_checked_on_the_one_availability_path():
    cat = code_only(src("outbound/SendCatalog.ets"))
    begin = cat[cat.index("async beginGeneration("):cat.index("async closeGeneration(")]
    assert "INSERT INTO source_generations" in begin and "INSERT INTO generation_boot" in begin
    assert begin.index("isBootId(this.bootId)") < begin.index("INSERT INTO source_generations")
    avail = cat[cat.index("private async availableOf("):cat.index("private async availableRowsOf(")]
    assert "LEFT JOIN generation_boot" in avail and "boots[i]!==this.bootId" in avail
    # every serving decision goes through availableOf: requestBudget and assertServable call it, authorizeBlock calls assertServable
    budget = cat[cat.index("async requestBudget("):cat.index("async authorizeBlock(")]
    assert "this.availableOf(" in budget and "BLOCK_GENERATION_STALE" in budget
    serve = cat[cat.index("async assertServable("):cat.index("async requestBudget(")]
    assert "this.availableOf(" in serve and "BLOCK_GENERATION_STALE" in serve
    auth = cat[cat.index("async authorizeBlock("):cat.index("async bindGenerationItem(")]
    assert "this.assertServable(" in auth and "availableOf(" not in auth
    record = cat[cat.index("async recordManifest("):cat.index("async available(")]
    assert "generation_boot" in record


def test_schema_two_adds_exactly_the_binding_objects():
    ddl = src("outbound/OutboundDDL.ets")
    # P2 moved the current schema to 3; version 1 and 2 stay migratable (test_p2_contract checks the version-3 objects)
    assert "OUTBOUND_SCHEMA_VERSION:string='4'" in ddl
    assert "OUTBOUND_PREVIOUS_SCHEMA_VERSION:string='1'" in ddl
    assert "OUTBOUND_MIGRATABLE_SCHEMA_VERSIONS:string[]=['1','2','3']" in ddl
    for name in ["generation_boot", "tr_generation_boot_parent", "tr_generation_boot_no_update", "tr_generation_boot_no_delete",
                 "tr_generation_close_boot"]:
        assert ddl.count('"' + name + '"') == 2, name  # in its object list and in the V2 list
    assert len(re.findall(r'"CREATE TABLE', ddl)) == 20   # 17 up to P1, +3 in P2
    assert len(re.findall(r'"CREATE TRIGGER', ddl)) == 42  # 34 up to P1, +8 in P2


def test_fs_boundary_decides_budgets_on_the_monotonic_clock_only():
    fs = code_only(src("FsBoundary.ets"))
    assert "Date.now" not in fs
    assert "setTimeout" not in fs and "clearTimeout" not in fs
    assert "new Deadline(" in fs and "new DeadlineTimer(" in fs
    assert "monotonicClock()" in fs
    # the late completion is compared with the clock first
    assert fs.count("if(!settled&&deadline.expired()){expire();}") == 2


def test_fs_boundary_clock_seam_is_never_used_by_production_code():
    for p in all_app_sources():
        text = code_only(p.read_text(encoding="utf-8"))
        if p.name == "FsBoundary.ets":
            assert text.count("useClock(") == 1  # the definition
        else:
            assert "useClock(" not in text, p


def test_every_completion_decides_the_running_budgets_and_a_quarantined_result_is_not_delivered():
    # P1.1 (P1-M01): both completion handlers poke every running budget before the result goes anywhere
    fs = code_only(src("FsBoundary.ets"))
    guarded = fs[fs.index("private guarded<T>("):fs.index("async run<T>(")]
    assert guarded.count("if(!settled&&deadline.expired()){expire();}\n        FsBoundary.pokeRunning();") == 2
    ok_branch = guarded[guarded.index("pending.then("):]
    assert ok_branch.index("FsBoundary.hasUncertain()") < ok_branch.index("resolve(value);")
    assert "FsBoundary.hasOverdue()||FsBoundary.retained.length>0" in fs
