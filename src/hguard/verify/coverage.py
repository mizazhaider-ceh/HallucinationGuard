"""Coverage enforcement: the anti-skip gate for exhaustive testing.

For a point under test (a parameter, an endpoint, a whole target) and a
vulnerability class, this computes which techniques across every depth tier
have been attempted, and whether an agent is allowed to conclude. The gate is
deliberately hard to satisfy: every tier must be exercised - not just basic
probes but bypasses, advanced methods, chaining, research and an exploitation
attempt. All agents and subagents share the same Attempt rows, so one agent's
work counts for the whole team and nothing is repeated or skipped.
"""
from __future__ import annotations

import math

from sqlalchemy import and_, select

from hguard.core.models import COVERED_STATES, Attempt
from hguard.db.session import session_scope
from hguard.verify.techniques import TIER_LABEL, TIERS, canonical, techniques_for

# minimum covered techniques required per tier before a conclusion is allowed
TIER_MIN = {"basic": 5, "bypass": 10, "advanced": 3, "chaining": 1,
            "research": 1, "exploit": 1, "oob": 1}
# and at least this many distinct techniques overall (or all of them if fewer)
GATE_MIN_TOTAL = 40


def _pid(s, project: str) -> str:
    from hguard.core.models import Project
    from sqlalchemy import or_
    p = s.scalar(select(Project).where(or_(Project.name == project, Project.id == project)))
    if p is None:
        from hguard.core.store import StoreError
        raise StoreError(f"unknown project {project!r}")
    return p.id


def coverage(project: str, subject: str, vuln_class: str) -> dict:
    """Depth coverage for one (subject, class), with the conclude gate."""
    canon = canonical(vuln_class)
    techs = techniques_for(canon)
    by_id = {t["id"]: t for t in techs}
    total = len(techs)

    with session_scope() as s:
        pid = _pid(s, project)
        rows = s.scalars(select(Attempt).where(and_(
            Attempt.project_id == pid, Attempt.subject == subject,
            Attempt.vuln_class == canon))).all()
    covered_ids = {a.technique_id for a in rows if a.status in COVERED_STATES}
    vuln_ids = {a.technique_id for a in rows if a.status == "vulnerable"}

    # per-tier accounting
    tiers = {}
    for tier in TIERS:
        t_techs = [t for t in techs if t["tier"] == tier]
        if not t_techs:
            continue
        t_total = len(t_techs)
        t_cov = sum(1 for t in t_techs if t["id"] in covered_ids)
        need = min(t_total, TIER_MIN.get(tier, 1))
        tiers[tier] = {"label": TIER_LABEL[tier], "total": t_total, "covered": t_cov,
                       "required": need, "complete": t_cov >= need,
                       "pct": round(t_cov / t_total, 3) if t_total else 1.0}

    covered = len(covered_ids)
    pct = round(covered / total, 3) if total else 0.0
    gate_total = min(total, GATE_MIN_TOTAL)
    tiers_complete = all(v["complete"] for v in tiers.values())
    can_conclude = tiers_complete and covered >= gate_total

    # the next things to try: uncovered techniques, deepest tiers first
    tier_order = {t: i for i, t in enumerate(TIERS)}
    missing = sorted(
        [t for t in techs if t["id"] not in covered_ids],
        key=lambda t: (not tiers.get(t["tier"], {}).get("complete", True),
                       -tier_order[t["tier"]]))
    reasons = []
    if not can_conclude:
        incomplete = [f"{v['label']} ({v['covered']}/{v['required']})"
                      for k, v in tiers.items() if not v["complete"]]
        if incomplete:
            reasons.append("tiers not yet satisfied: " + ", ".join(incomplete))
        if covered < gate_total:
            reasons.append(f"only {covered}/{gate_total} minimum techniques attempted")

    return {
        "subject": subject, "vuln_class": canon,
        "total_techniques": total, "covered": covered, "pct": pct,
        "gate_min": gate_total, "tiers": tiers, "tiers_complete": tiers_complete,
        "can_conclude": can_conclude, "vulnerable_hits": len(vuln_ids),
        "reasons": reasons,
        "next_techniques": [
            {"id": t["id"], "name": t["name"], "tier": t["tier"],
             "payloads": t["payloads"], "think": t["think"], "ref": t["ref"]}
            for t in missing[:25]],
    }


def coverage_overview(project: str) -> dict:
    """All (subject, class) pairs that have any attempts, with their gate state."""
    with session_scope() as s:
        pid = _pid(s, project)
        rows = s.scalars(select(Attempt).where(Attempt.project_id == pid)).all()
    pairs = sorted({(a.subject, a.vuln_class) for a in rows})
    out = []
    blocked = 0
    for subject, vc in pairs:
        cov = coverage(project, subject, vc)
        out.append({"subject": subject, "vuln_class": vc, "pct": cov["pct"],
                    "covered": cov["covered"], "total": cov["total_techniques"],
                    "can_conclude": cov["can_conclude"],
                    "vulnerable_hits": cov["vulnerable_hits"]})
        if not cov["can_conclude"]:
            blocked += 1
    return {"points": out, "total_points": len(out), "blocked": blocked,
            "complete": len(out) - blocked}
