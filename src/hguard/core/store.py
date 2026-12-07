"""ClaimStore: writes and queries for claims, evidence, verdicts and attempts."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import and_, func, or_, select

from hguard.core.models import (Attempt, Check, Claim, Evidence, Project,
                                Source, Verdict)
from hguard.db.session import init_db, session_scope


class StoreError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sha(obj: Any) -> str:
    raw = obj if isinstance(obj, (str, bytes)) else json.dumps(obj, sort_keys=True)
    if isinstance(raw, str):
        raw = raw.encode()
    return hashlib.sha256(raw).hexdigest()


def _fingerprint(kind: str, subject: str, assertion: str) -> str:
    return _sha(f"{kind}|{subject}|{assertion}".lower())[:40]


def claim_dict(c: Claim) -> dict:
    return {"id": c.id, "kind": c.kind, "subject": c.subject, "assertion": c.assertion,
            "vuln_class": c.vuln_class, "source_id": c.source_id,
            "external_ref": c.external_ref, "target_url": c.target_url, "method": c.method,
            "confidence_claimed": round(c.confidence_claimed, 4), "status": c.status,
            "attributes": c.attributes or {},
            "created_at": c.created_at.isoformat(), "updated_at": c.updated_at.isoformat()}


def evidence_dict(e: Evidence) -> dict:
    return {"id": e.id, "claim_id": e.claim_id, "kind": e.kind, "content": e.content or {},
            "sha256": e.sha256, "replayable": e.replayable, "meta": e.meta or {},
            "created_at": e.created_at.isoformat()}


def verdict_dict(v: Verdict, checks: list[Check] | None = None) -> dict:
    d = {"id": v.id, "claim_id": v.claim_id, "grade": v.grade,
         "support_score": round(v.support_score, 4), "method": v.method,
         "reasons": v.reasons or [], "is_latest": v.is_latest,
         "created_at": v.created_at.isoformat()}
    if checks is not None:
        d["checks"] = [{"name": c.name, "category": c.category, "score": round(c.score, 4),
                        "passed": c.passed, "detail": c.detail} for c in checks]
    return d


class ClaimStore:
    def __init__(self, database_url: str | None = None):
        init_db(database_url)

    def ensure_project(self, name: str) -> str:
        with session_scope() as s:
            p = s.scalar(select(Project).where(Project.name == name))
            if p is None:
                p = Project(name=name)
                s.add(p)
                s.flush()
            return p.id

    def _pid(self, s, project: str) -> str:
        p = s.scalar(select(Project).where(or_(Project.name == project, Project.id == project)))
        if p is None:
            raise StoreError(f"unknown project {project!r}")
        return p.id

    # ---- writes ------------------------------------------------------------
    def add_source(self, project: str, name: str, kind: str = "agent") -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            src = s.scalar(select(Source).where(and_(Source.project_id == pid,
                                                     Source.name == name)))
            if src is None:
                src = Source(project_id=pid, name=name, kind=kind)
                s.add(src)
                s.flush()
            return {"id": src.id, "name": src.name, "kind": src.kind}

    def add_claim(self, project: str, *, kind: str, subject: str, assertion: str,
                  vuln_class: str = "", source: str | None = None, source_kind: str = "agent",
                  external_ref: str = "", target_url: str = "", method: str = "",
                  confidence_claimed: float = 0.5, attributes: dict | None = None) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            src_id = None
            if source:
                src = s.scalar(select(Source).where(and_(Source.project_id == pid,
                                                         Source.name == source)))
                if src is None:
                    src = Source(project_id=pid, name=source, kind=source_kind)
                    s.add(src)
                    s.flush()
                src_id = src.id
            fp = _fingerprint(kind, subject, assertion)
            c = s.scalar(select(Claim).where(and_(Claim.project_id == pid,
                                                  Claim.fingerprint == fp)))
            if c is None:
                c = Claim(project_id=pid, fingerprint=fp, kind=kind, subject=subject,
                          assertion=assertion, vuln_class=vuln_class, source_id=src_id,
                          external_ref=external_ref, target_url=target_url, method=method,
                          confidence_claimed=confidence_claimed, attributes=attributes or {})
                s.add(c)
                s.flush()
            else:
                c.updated_at = _now()
                if attributes:
                    c.attributes = {**(c.attributes or {}), **attributes}
            return claim_dict(c)

    def add_evidence(self, project: str, *, claim_id: str | None, kind: str,
                     content: dict, replayable: bool = False, meta: dict | None = None) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            e = Evidence(project_id=pid, claim_id=claim_id, kind=kind, content=content,
                         sha256=_sha(content), replayable=replayable, meta=meta or {})
            s.add(e)
            s.flush()
            return evidence_dict(e)

    def set_verdict(self, project: str, claim_id: str, grade: str, support_score: float,
                    reasons: list[str], checks: list[dict], method: str = "panel") -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            for old in s.scalars(select(Verdict).where(and_(
                    Verdict.claim_id == claim_id, Verdict.is_latest.is_(True)))).all():
                old.is_latest = False
            v = Verdict(project_id=pid, claim_id=claim_id, grade=grade,
                        support_score=support_score, method=method, reasons=reasons,
                        is_latest=True)
            s.add(v)
            s.flush()
            for c in checks:
                s.add(Check(verdict_id=v.id, name=c["name"], category=c["category"],
                            score=c.get("score", 0.0), passed=c.get("passed", False),
                            detail=c.get("detail", "")))
            c_obj = s.get(Claim, claim_id)
            if c_obj:
                c_obj.status = "verified" if grade in ("evidence-backed",
                                                       "partially-supported") else \
                    ("disputed" if grade in ("contradicted", "false-positive") else "pending")
            s.flush()
            cks = s.scalars(select(Check).where(Check.verdict_id == v.id)).all()
            return verdict_dict(v, list(cks))

    def record_attempt(self, project: str, *, subject: str, vuln_class: str,
                       technique_id: str, tier: str = "basic", status: str = "tested",
                       agent: str = "", payload: str = "", evidence_id: str | None = None,
                       note: str = "") -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            a = s.scalar(select(Attempt).where(and_(
                Attempt.project_id == pid, Attempt.subject == subject,
                Attempt.technique_id == technique_id)))
            if a is None:
                a = Attempt(project_id=pid, subject=subject, vuln_class=vuln_class,
                            technique_id=technique_id, tier=tier, status=status,
                            agent=agent, payload=payload, evidence_id=evidence_id, note=note)
                s.add(a)
            else:
                a.status = status
                a.tier = tier
                a.agent = agent or a.agent
                a.payload = payload or a.payload
                a.evidence_id = evidence_id or a.evidence_id
                a.note = note or a.note
                a.updated_at = _now()
            s.flush()
            return {"id": a.id, "subject": a.subject, "technique_id": a.technique_id,
                    "status": a.status, "tier": a.tier}

    # ---- reads -------------------------------------------------------------
    def get_claim(self, project: str, claim_id: str) -> dict | None:
        with session_scope() as s:
            pid = self._pid(s, project)
            c = s.get(Claim, claim_id)
            if c is None or c.project_id != pid:
                return None
            d = claim_dict(c)
            if c.source_id:
                src = s.get(Source, c.source_id)
                d["source"] = {"id": src.id, "name": src.name, "kind": src.kind} if src else None
            d["evidence"] = [evidence_dict(e) for e in
                             s.scalars(select(Evidence).where(Evidence.claim_id == c.id)).all()]
            v = s.scalar(select(Verdict).where(and_(Verdict.claim_id == c.id,
                                                    Verdict.is_latest.is_(True))))
            if v:
                cks = s.scalars(select(Check).where(Check.verdict_id == v.id)).all()
                d["verdict"] = verdict_dict(v, list(cks))
            else:
                d["verdict"] = None
            return d

    def list_claims(self, project: str, *, grade: str | None = None, kind: str | None = None,
                    vuln_class: str | None = None, source: str | None = None,
                    status: str | None = None, limit: int = 1000) -> list[dict]:
        with session_scope() as s:
            pid = self._pid(s, project)
            rows = s.scalars(select(Claim).where(Claim.project_id == pid)
                             .order_by(Claim.updated_at.desc()).limit(limit)).all()
            latest = {v.claim_id: v for v in s.scalars(select(Verdict).where(and_(
                Verdict.project_id == pid, Verdict.is_latest.is_(True)))).all()}
            srcs = {x.id: x for x in s.scalars(select(Source).where(Source.project_id == pid)).all()}
            out = []
            for c in rows:
                d = claim_dict(c)
                v = latest.get(c.id)
                d["grade"] = v.grade if v else "unverified"
                d["support_score"] = round(v.support_score, 4) if v else 0.0
                d["source_name"] = srcs[c.source_id].name if c.source_id in srcs else ""
                out.append(d)
            if grade:
                out = [d for d in out if d["grade"] == grade]
            if kind:
                out = [d for d in out if d["kind"] == kind]
            if vuln_class:
                out = [d for d in out if d["vuln_class"] == vuln_class]
            if source:
                out = [d for d in out if d["source_name"] == source]
            if status:
                out = [d for d in out if d["status"] == status]
            return out

    def source_reliability(self, project: str) -> list[dict]:
        """Per-source scoreboard: how often each agent/tool is right."""
        claims = self.list_claims(project)
        agg: dict[str, dict] = {}
        for c in claims:
            name = c["source_name"] or "(unattributed)"
            a = agg.setdefault(name, {"source": name, "total": 0, "by_grade": {}})
            a["total"] += 1
            a["by_grade"][c["grade"]] = a["by_grade"].get(c["grade"], 0) + 1
        for a in agg.values():
            g = a["by_grade"]
            good = g.get("evidence-backed", 0) + 0.5 * g.get("partially-supported", 0)
            bad = g.get("false-positive", 0) + g.get("contradicted", 0)
            graded = good + bad
            a["reliability"] = round(good / graded, 3) if graded else None
            a["false_positives"] = g.get("false-positive", 0) + g.get("contradicted", 0)
            a["verified"] = g.get("evidence-backed", 0)
        return sorted(agg.values(), key=lambda x: (x["reliability"] is None, -(x["reliability"] or 0)))

    def posture(self, project: str) -> dict:
        claims = self.list_claims(project)
        by_grade: dict[str, int] = {}
        by_class: dict[str, int] = {}
        for c in claims:
            by_grade[c["grade"]] = by_grade.get(c["grade"], 0) + 1
            if c["vuln_class"]:
                by_class[c["vuln_class"]] = by_class.get(c["vuln_class"], 0) + 1
        verified = by_grade.get("evidence-backed", 0)
        fp = by_grade.get("false-positive", 0) + by_grade.get("contradicted", 0)
        graded = verified + fp + by_grade.get("partially-supported", 0)
        trust = round(verified / graded, 3) if graded else None
        return {"claims_total": len(claims), "claims_by_grade": by_grade,
                "claims_by_class": by_class, "verified": verified,
                "false_positives": fp, "unverified": by_grade.get("unverified", 0),
                "trust_score": trust,
                "sources": self.source_reliability(project)[:12]}

    def stats(self, project: str) -> dict:
        with session_scope() as s:
            pid = self._pid(s, project)
            n = lambda m: s.scalar(select(func.count()).select_from(m).where(m.project_id == pid))
            return {"claims": n(Claim), "evidence": n(Evidence), "verdicts": n(Verdict),
                    "sources": n(Source), "attempts": n(Attempt)}

    def graph(self, project: str, limit: int = 4000) -> dict:
        """Project claims/sources/evidence/verdicts to nodes + edges."""
        with session_scope() as s:
            pid = self._pid(s, project)
            claims = s.scalars(select(Claim).where(Claim.project_id == pid).limit(limit)).all()
            srcs = {x.id: x for x in s.scalars(select(Source).where(Source.project_id == pid)).all()}
            latest = {v.claim_id: v for v in s.scalars(select(Verdict).where(and_(
                Verdict.project_id == pid, Verdict.is_latest.is_(True)))).all()}
            nodes, edges = [], []
            seen_subj = set()
            for sid, src in srcs.items():
                nodes.append({"id": "src:" + sid, "type": "source", "label": src.name})
            for c in claims:
                grade = latest[c.id].grade if c.id in latest else "unverified"
                nodes.append({"id": "clm:" + c.id, "type": "claim", "label": c.assertion[:60],
                              "grade": grade, "vuln_class": c.vuln_class})
                if c.source_id:
                    edges.append({"id": "e1" + c.id, "source_id": "clm:" + c.id,
                                  "relation": "MADE_BY", "target_id": "src:" + c.source_id})
                subj = "sub:" + _sha(c.subject)[:12]
                if subj not in seen_subj:
                    seen_subj.add(subj)
                    nodes.append({"id": subj, "type": "subject", "label": c.subject[:50]})
                edges.append({"id": "e2" + c.id, "source_id": "clm:" + c.id,
                              "relation": "ABOUT", "target_id": subj})
            return {"nodes": nodes, "edges": edges}
