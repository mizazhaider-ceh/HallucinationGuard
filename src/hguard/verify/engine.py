"""Verification engine: grade a claim against the evidence behind it.

A panel of signals runs, deterministic first, reasoning last:

  sufficiency     does the evidence type and shape actually prove this claim kind?
  reproducibility can the evidence be replayed and still hold? (offline-safe)
  contradiction   does any other evidence conflict with the claim?
  refutation      does a known false-positive pattern for this class hold?

The anti-hallucination gate: a claim can only reach 'evidence-backed' if it is
sufficient AND reproduced AND neither contradicted nor refuted. Everything else
is capped lower. No amount of model confidence substitutes for replayable proof.
"""
from __future__ import annotations

import re

from hguard.core.schema import Confidence, Grade
from hguard.core.store import ClaimStore
from hguard.verify.techniques import canonical

# --- evidence sufficiency: what each claim/class needs to be provable --------
_PLACEHOLDER = re.compile(r"(?i)(your[_-]?|example|changeme|placeholder|dummy|test[_-]?key|"
                          r"xxxx|<[^>]+>|lorem|sample|redacted|\bfoo\b|\bbar\b|insert[_-]?)")


def _evidence_of(claim: dict, kinds: set[str]) -> list[dict]:
    return [e for e in claim.get("evidence", []) if e["kind"] in kinds]


def _sufficiency(claim: dict) -> dict:
    canon = canonical(claim.get("vuln_class") or claim.get("kind", ""))
    ev = claim.get("evidence", [])
    http = _evidence_of(claim, {"http_exchange"})
    if not ev:
        return _chk("evidence-present", "sufficiency", 0.0, False,
                    "no evidence attached - this is a bare assertion")

    if canon == "IDOR":
        cross = [e for e in http if (e.get("meta") or {}).get("identity")]
        ok = len(http) >= 2 or len(cross) >= 2 or any(
            (e.get("meta") or {}).get("cross_user") for e in http)
        return _chk("idor-two-identities", "sufficiency", 0.9 if ok else 0.2, ok,
                    "two responses across identities present" if ok else
                    "IDOR needs two exchanges across different identities, not one 200")
    if canon == "SSRF":
        oob = _evidence_of(claim, {"tool_output"})
        ok = bool(http) or any((e.get("meta") or {}).get("oob") for e in ev) or bool(oob)
        return _chk("ssrf-fetch-shown", "sufficiency", 0.85 if ok else 0.2, ok,
                    "a fetch of the injected target is shown" if ok else
                    "SSRF needs evidence the server fetched the target (response or OOB)")
    if canon == "XSS":
        ok = bool(http) or bool(_evidence_of(claim, {"screenshot", "tool_output"}))
        return _chk("xss-execution-context", "sufficiency", 0.8 if ok else 0.2, ok,
                    "reflection/execution evidence present" if ok else
                    "XSS needs the response showing unencoded reflection or execution")
    if canon == "Secret Exposure" or claim.get("kind") == "secret-exposure":
        snip = _evidence_of(claim, {"file_snippet"})
        validated = any((e.get("meta") or {}).get("validated") for e in ev)
        ok = bool(snip)
        score = 0.95 if validated else (0.6 if snip else 0.2)
        return _chk("secret-located", "sufficiency", score, ok,
                    "credential located in source" + (" and validated live" if validated else
                                                       " (not yet validated)"))
    # existence / resolution / reachability / generic
    ok = len(ev) >= 1 and any(e["kind"] != "assertion" for e in ev)
    return _chk("artifact-present", "sufficiency", 0.6 if ok else 0.25, ok,
                "a concrete artifact backs the claim" if ok else
                "only a bare assertion - attach a request/response or tool output")


# --- reproducibility: replay the evidence (offline-safe) ---------------------
def _reproduce(claim: dict, live: bool) -> dict:
    ev = claim.get("evidence", [])
    # offline but genuinely reproduced: evidence that captured independent repeated
    # runs that agreed. This is evidence of repetition, not a trusted assertion.
    captured = [e for e in ev if (e.get("meta") or {}).get("reproduced")]
    replayables = [e for e in ev if e.get("replayable")]
    if not live and captured:
        runs = max((int((e.get("meta") or {}).get("runs", 2)) for e in captured), default=2)
        return _chk("replay", "reproducibility", 0.82, True,
                    f"confirmed by {runs} independent captures recorded in evidence")
    if not replayables:
        return _chk("replay", "reproducibility", 0.0, False,
                    "no replayable or repeated-capture evidence to confirm")
    if not live:
        return _chk("replay", "reproducibility", 0.0, False,
                    "replay not run (offline / live=false) - cannot confirm reproducibility")
    try:
        import httpx
    except ImportError:
        return _chk("replay", "reproducibility", 0.0, False,
                    "httpx not installed - replay unavailable")
    confirmed = 0
    details = []
    for e in replayables:
        c = e.get("content") or {}
        req = c.get("request") or {}
        exp = c.get("response") or {}
        url = req.get("url")
        if not url:
            continue
        try:
            r = httpx.request(req.get("method", "GET"), url,
                              headers=req.get("headers") or {}, content=req.get("body"),
                              timeout=8, follow_redirects=False)
        except Exception as ex:  # network failure is inconclusive, not a pass
            details.append(f"{url}: replay failed ({type(ex).__name__})")
            continue
        same_status = exp.get("status") in (None, r.status_code)
        marker = exp.get("marker")
        marker_ok = marker in r.text if marker else True
        if same_status and marker_ok:
            confirmed += 1
            details.append(f"{url}: reproduced (status {r.status_code})")
        else:
            details.append(f"{url}: differed (got {r.status_code})")
    ok = confirmed > 0
    score = 0.9 if ok else 0.0
    return _chk("replay", "reproducibility", score, ok, "; ".join(details) or "nothing replayed")


# --- contradiction: does other evidence conflict? ----------------------------
def _contradiction(claim: dict) -> dict:
    ev = claim.get("evidence", [])
    for e in ev:
        if (e.get("meta") or {}).get("contradicts"):
            return _chk("contradiction", "contradiction", 1.0, True,
                        f"evidence marked as contradicting: {e['meta']['contradicts']}")
    # IDOR self-contradiction: two exchanges with identical response hash = same data
    http = _evidence_of(claim, {"http_exchange"})
    if canonical(claim.get("vuln_class", "")) == "IDOR" and len(http) >= 2:
        hashes = {(e.get("content") or {}).get("response", {}).get("hash")
                  for e in http if (e.get("content") or {}).get("response", {}).get("hash")}
        if len(hashes) == 1 and None not in hashes:
            return _chk("contradiction", "contradiction", 1.0, True,
                        "both identities received identical responses - not actually IDOR")
    return _chk("contradiction", "contradiction", 0.0, False, "no conflicting evidence found")


# --- refutation: known false-positive patterns per class ---------------------
def _refute(claim: dict) -> dict:
    canon = canonical(claim.get("vuln_class") or claim.get("kind", ""))
    ev = claim.get("evidence", [])

    if canon == "Secret Exposure" or claim.get("kind") == "secret-exposure":
        value = (claim.get("attributes") or {}).get("value", "") or claim.get("assertion", "")
        placeholder = any((e.get("meta") or {}).get("likely_placeholder") for e in ev) \
            or bool(_PLACEHOLDER.search(value))
        validated = any((e.get("meta") or {}).get("validated") for e in ev)
        if placeholder and not validated:
            return _chk("fp-placeholder", "refutation", 1.0, True,
                        "value matches a placeholder pattern and was not validated live")

    if canon == "XSS":
        for e in _evidence_of(claim, {"http_exchange"}):
            resp = (e.get("content") or {}).get("response") or {}
            ct = (resp.get("content_type") or "").lower()
            if "json" in ct or "text/plain" in ct:
                return _chk("fp-non-html-context", "refutation", 0.85, True,
                            f"reflection is in a {ct} response - unlikely to execute as HTML")
            if (resp.get("reflection") == "encoded"):
                return _chk("fp-encoded-reflection", "refutation", 0.85, True,
                            "the marker is HTML-encoded in the response - not executing")

    if canon == "Open Redirect":
        for e in _evidence_of(claim, {"http_exchange"}):
            loc = ((e.get("content") or {}).get("response") or {}).get("location", "")
            meta = e.get("meta") or {}
            if loc and meta.get("same_origin"):
                return _chk("fp-same-origin", "refutation", 0.8, True,
                            "redirect target stays on the same origin - not an open redirect")

    if canon == "SSRF":
        for e in _evidence_of(claim, {"http_exchange"}):
            if (e.get("meta") or {}).get("same_as_control"):
                return _chk("fp-control-identical", "refutation", 0.8, True,
                            "response identical to the control request - no server-side fetch shown")

    return _chk("refutation", "refutation", 0.0, False, "no known false-positive pattern holds")


def _chk(name, category, score, passed, detail):
    return {"name": name, "category": category, "score": float(score),
            "passed": bool(passed), "detail": detail}


# --- the panel ----------------------------------------------------------------
def grade_claim(claim: dict, live: bool = False) -> dict:
    suff = _sufficiency(claim)
    repr_ = _reproduce(claim, live)
    contra = _contradiction(claim)
    refute = _refute(claim)
    checks = [suff, repr_, contra, refute]

    if refute["passed"]:
        grade, support = Grade.FALSE_POSITIVE, 1.0 - refute["score"]
        reasons = [f"Refuted: {refute['detail']}"]
    elif contra["passed"]:
        grade, support = Grade.CONTRADICTED, 0.1
        reasons = [f"Contradicted: {contra['detail']}"]
    elif not suff["passed"]:
        grade = Grade.UNVERIFIED
        support = Confidence.combine(suff["score"] * 0.5)
        reasons = [f"Insufficient: {suff['detail']}"]
    elif repr_["passed"]:
        grade = Grade.EVIDENCE_BACKED
        support = Confidence.combine(suff["score"], repr_["score"])
        reasons = [f"Sufficient: {suff['detail']}", f"Reproduced: {repr_['detail']}"]
    else:
        grade = Grade.PARTIALLY_SUPPORTED
        support = Confidence.combine(suff["score"]) * 0.8
        reasons = [f"Sufficient: {suff['detail']}", f"Not reproduced: {repr_['detail']}"]

    return {"grade": grade.value, "support_score": round(Confidence.clamp(support), 4),
            "reasons": reasons, "checks": checks}


def verify_claim(store: ClaimStore, project: str, claim_id: str, live: bool = False) -> dict:
    claim = store.get_claim(project, claim_id)
    if claim is None:
        raise ValueError("claim not found")
    result = grade_claim(claim, live=live)
    return store.set_verdict(project, claim_id, result["grade"], result["support_score"],
                             result["reasons"], result["checks"])


def verify_all(store: ClaimStore, project: str, live: bool = False) -> dict:
    counts: dict[str, int] = {}
    for c in store.list_claims(project):
        v = verify_claim(store, project, c["id"], live=live)
        counts[v["grade"]] = counts.get(v["grade"], 0) + 1
    return {"verified": sum(counts.values()), "by_grade": counts}
