"""HallucinationGuard tests: grading, techniques, coverage gate, experts, store."""
from __future__ import annotations

import pytest

from hguard.core.store import ClaimStore
from hguard.seed import seed_demo
from hguard.verify.coverage import coverage
from hguard.verify.engine import grade_claim, verify_all
from hguard.verify.experts import agent_protocol, expert_brief
from hguard.verify.techniques import (canonical, known_classes,
                                      techniques_for, tier_breakdown)


@pytest.fixture()
def store(tmp_path):
    return ClaimStore(f"sqlite:///{tmp_path}/h.db")


# --- technique catalog ------------------------------------------------------
def test_catalog_has_80_plus_classes():
    assert len(known_classes()) >= 80


def test_every_class_has_100_plus_techniques_across_tiers():
    for c in known_classes():
        techs = techniques_for(c)
        assert len(techs) >= 100, f"{c} has only {len(techs)}"
        tiers = {t for t, n in tier_breakdown(c).items() if n}
        assert len(tiers) >= 5, f"{c} spans only {tiers}"


def test_technique_ids_are_unique_per_class():
    for c in ["IDOR", "SSRF", "XSS", "SQLi"]:
        ids = [t["id"] for t in techniques_for(c)]
        assert len(ids) == len(set(ids)), f"duplicate ids in {c}"


def test_canonical_normalisation():
    assert canonical("IDOR / BOLA") == "IDOR"
    assert canonical("Reflected / Stored XSS") == "XSS"
    assert canonical("Path Traversal / LFI") == "Path Traversal"
    assert canonical("log4shell") == "JNDI Injection"
    assert canonical("Server-Side Request Forgery") == "SSRF"


# --- verification grades ----------------------------------------------------
def test_grade_evidence_backed():
    claim = {"vuln_class": "IDOR", "kind": "vulnerability", "evidence": [
        {"kind": "http_exchange", "replayable": False,
         "content": {"response": {"hash": "a"}}, "meta": {"identity": "alice"}},
        {"kind": "http_exchange", "replayable": False,
         "content": {"response": {"hash": "b"}}, "meta": {"identity": "alice", "cross_user": True}},
        {"kind": "tool_output", "content": {}, "meta": {"reproduced": True, "runs": 3}}]}
    r = grade_claim(claim, live=False)
    assert r["grade"] == "evidence-backed"


def test_grade_unverified_when_no_evidence():
    claim = {"vuln_class": "XSS", "kind": "vulnerability", "evidence": []}
    assert grade_claim(claim)["grade"] == "unverified"


def test_grade_contradicted_identical_idor_responses():
    claim = {"vuln_class": "IDOR", "kind": "vulnerability", "evidence": [
        {"kind": "http_exchange", "content": {"response": {"hash": "same"}}, "meta": {"identity": "a"}},
        {"kind": "http_exchange", "content": {"response": {"hash": "same"}}, "meta": {"identity": "b"}}]}
    assert grade_claim(claim)["grade"] == "contradicted"


def test_grade_false_positive_placeholder_secret():
    claim = {"vuln_class": "Secret Exposure", "kind": "secret-exposure",
             "assertion": "key your_api_key_here", "attributes": {"value": "your_api_key_here"},
             "evidence": [{"kind": "file_snippet", "content": {}, "meta": {"likely_placeholder": True}}]}
    assert grade_claim(claim)["grade"] == "false-positive"


def test_grade_false_positive_json_xss():
    claim = {"vuln_class": "XSS", "kind": "vulnerability", "evidence": [
        {"kind": "http_exchange",
         "content": {"response": {"content_type": "application/json", "reflection": "raw"}}}]}
    assert grade_claim(claim)["grade"] == "false-positive"


def test_grade_partially_supported_without_repro():
    claim = {"vuln_class": "SSRF", "kind": "vulnerability", "evidence": [
        {"kind": "http_exchange", "replayable": False,
         "content": {"response": {"marker": "meta-data"}}}]}
    assert grade_claim(claim)["grade"] == "partially-supported"


def test_anti_hallucination_gate_blocks_evidence_backed_without_repro():
    # sufficient but not reproduced -> never evidence-backed
    claim = {"vuln_class": "IDOR", "kind": "vulnerability", "evidence": [
        {"kind": "http_exchange", "content": {"response": {"hash": "a"}}, "meta": {"identity": "a"}},
        {"kind": "http_exchange", "content": {"response": {"hash": "b"}}, "meta": {"identity": "b"}}]}
    assert grade_claim(claim, live=False)["grade"] == "partially-supported"


# --- coverage gate ----------------------------------------------------------
def test_coverage_gate_blocks_then_opens(store):
    store.ensure_project("p")
    subj, vc = "id on /x", "IDOR"
    assert coverage("p", subj, vc)["can_conclude"] is False
    # record attempts satisfying every tier minimum + the overall floor
    from hguard.verify.coverage import GATE_MIN_TOTAL, TIER_MIN
    from hguard.verify.techniques import TIERS
    techs = techniques_for(vc)
    chosen = []
    for tier in TIERS:
        chosen += [t for t in techs if t["tier"] == tier][:TIER_MIN.get(tier, 1)]
    chosen += [t for t in techs if t not in chosen][:GATE_MIN_TOTAL]
    for t in chosen:
        store.record_attempt("p", subject=subj, vuln_class=vc, technique_id=t["id"],
                             tier=t["tier"], status="tested")
    cov = coverage("p", subj, vc)
    assert cov["tiers_complete"] and cov["can_conclude"]


def test_coverage_lists_next_techniques(store):
    store.ensure_project("p")
    cov = coverage("p", "q on /s", "SSRF")
    assert cov["next_techniques"], "a blocked point must suggest what to try next"
    assert not cov["can_conclude"]


# --- experts ----------------------------------------------------------------
def test_expert_brief():
    b = expert_brief("IDOR")
    assert b["technique_count"] >= 100
    assert "specialist" in b["persona"]
    assert set(b["tiers"]) and "exploit" in b["tiers"]
    assert b["mandate"] and b["critical_thinking"]


def test_agent_protocol_text():
    p = agent_protocol()
    assert "coverage" in p.lower() and "evidence" in p.lower()


# --- store + integration ----------------------------------------------------
def test_claim_dedup(store):
    store.ensure_project("p")
    a = store.add_claim("p", kind="vulnerability", subject="x", assertion="same")
    b = store.add_claim("p", kind="vulnerability", subject="x", assertion="same")
    assert a["id"] == b["id"]


def test_seed_demo_produces_all_grades(store):
    res = seed_demo(store, "demo")
    grades = res["claims_by_grade"]
    for g in ("evidence-backed", "false-positive", "unverified", "contradicted"):
        assert g in grades, f"missing grade {g}"
    assert res["claims"] == 7


def test_source_reliability_flags_noisy_agent(store):
    seed_demo(store, "demo")
    board = {r["source"]: r for r in store.source_reliability("demo")}
    assert board["noisy-agent"]["reliability"] == 0.0
    assert board["idor-expert"]["reliability"] == 1.0


def test_verify_all_is_idempotent(store):
    seed_demo(store, "demo")
    first = verify_all(store, "demo")
    second = verify_all(store, "demo")
    assert first["by_grade"] == second["by_grade"]
