"""Self-contained demo dataset.

Builds a realistic set of claims that exercises every verdict grade, plus
testing attempts that leave one point's coverage gate GREEN and another BLOCKED,
and several sources so the reliability scoreboard is populated. No external
service is required - HallucinationGuard stands alone.
"""
from __future__ import annotations

from hguard.core.store import ClaimStore
from hguard.verify.coverage import GATE_MIN_TOTAL, TIER_MIN
from hguard.verify.engine import verify_all
from hguard.verify.techniques import TIERS, techniques_for


def seed_demo(store: ClaimStore, project: str = "demo") -> dict:
    store.ensure_project(project)

    def claim(**kw):
        ev = kw.pop("evidence", [])
        c = store.add_claim(project, **kw)
        for e in ev:
            store.add_evidence(project, claim_id=c["id"], **e)
        return c

    # 1. EVIDENCE-BACKED IDOR: two identities, different data, repeated capture
    claim(kind="vulnerability", vuln_class="IDOR", source="idor-expert",
          subject="id on GET /api/v2/orders",
          assertion="IDOR: order id is enumerable across accounts",
          target_url="https://app.example.com/api/v2/orders", method="GET",
          confidence_claimed=0.8,
          evidence=[
              {"kind": "http_exchange", "replayable": True,
               "content": {"request": {"method": "GET", "url": "https://app.example.com/api/v2/orders?id=1001"},
                           "response": {"status": 200, "hash": "aaa", "marker": "alice@"}},
               "meta": {"identity": "alice"}},
              {"kind": "http_exchange", "replayable": True,
               "content": {"request": {"method": "GET", "url": "https://app.example.com/api/v2/orders?id=1002"},
                           "response": {"status": 200, "hash": "bbb", "marker": "bob@"}},
               "meta": {"identity": "alice", "cross_user": True}},
              {"kind": "tool_output", "content": {"note": "repeated 3x, consistent"},
               "meta": {"reproduced": True, "runs": 3}},
          ])

    # 2. PARTIALLY-SUPPORTED SSRF: fetch shown, not reproduced
    claim(kind="vulnerability", vuln_class="SSRF", source="ssrf-expert",
          subject="url on POST /api/fetch",
          assertion="SSRF: server fetches attacker URL (metadata reachable)",
          target_url="https://app.example.com/api/fetch", method="POST",
          confidence_claimed=0.7,
          evidence=[{"kind": "http_exchange", "replayable": False,
                     "content": {"request": {"method": "POST", "url": "https://app.example.com/api/fetch",
                                             "body": '{"url":"http://169.254.169.254/latest/meta-data/"}'},
                                 "response": {"status": 200, "marker": "iam/security-credentials"}},
                     "meta": {}}])

    # 3. UNVERIFIED XSS: bare assertion, no evidence
    claim(kind="vulnerability", vuln_class="Reflected / Stored XSS", source="xss-expert",
          subject="q on GET /search",
          assertion="Reflected XSS suspected in the search box",
          target_url="https://app.example.com/search", method="GET", confidence_claimed=0.5)

    # 4. CONTRADICTED IDOR: both identities got identical responses
    claim(kind="vulnerability", vuln_class="IDOR", source="noisy-agent",
          subject="id on GET /api/v2/users",
          assertion="IDOR: user profile leaks across accounts",
          target_url="https://app.example.com/api/v2/users", method="GET",
          confidence_claimed=0.9,
          evidence=[
              {"kind": "http_exchange", "content": {"response": {"status": 200, "hash": "same"}},
               "meta": {"identity": "alice"}},
              {"kind": "http_exchange", "content": {"response": {"status": 200, "hash": "same"}},
               "meta": {"identity": "bob"}},
          ])

    # 5. FALSE-POSITIVE secret: placeholder value
    claim(kind="secret-exposure", vuln_class="Secret Exposure", source="noisy-agent",
          subject="config.js", assertion="Hardcoded API key: your_api_key_here",
          confidence_claimed=0.6, attributes={"value": "your_api_key_here"},
          evidence=[{"kind": "file_snippet",
                     "content": {"file": "config.js", "line": 12, "snippet": "apiKey: 'your_api_key_here'"},
                     "meta": {"likely_placeholder": True}}])

    # 6. FALSE-POSITIVE XSS: reflection is in a JSON response
    claim(kind="vulnerability", vuln_class="XSS", source="noisy-agent",
          subject="callback on GET /api/data",
          assertion="Reflected XSS via callback parameter",
          target_url="https://app.example.com/api/data", method="GET", confidence_claimed=0.7,
          evidence=[{"kind": "http_exchange",
                     "content": {"request": {"url": "https://app.example.com/api/data?callback=<script>"},
                                 "response": {"status": 200, "content_type": "application/json",
                                              "reflection": "encoded"}}}])

    # 7. EVIDENCE-BACKED secret: validated live + repeated
    claim(kind="secret-exposure", vuln_class="Secret Exposure", source="secret-scanner",
          subject="bundle.js", assertion="Live AWS access key exposed in bundle.js",
          confidence_claimed=0.8, attributes={"value": "AKIAZ7XYQ8R2MNPQ4TUV"},
          evidence=[{"kind": "file_snippet",
                     "content": {"file": "bundle.js", "line": 240, "snippet": "AWS_KEY='AKIAZ7XYQ8R2MNPQ4TUV'"},
                     "meta": {"validated": True, "reproduced": True, "runs": 2}}])

    # --- coverage: make point A GREEN, point B BLOCKED ----------------------
    _cover_point(store, project, "id on GET /api/v2/orders", "IDOR", full=True, hit=True)
    _cover_point(store, project, "url on POST /api/fetch", "SSRF", full=False)

    verify_all(store, project, live=False)
    return {"project": project, **store.stats(project), **store.posture(project)}


def _cover_point(store, project, subject, vuln_class, *, full: bool, hit: bool = False):
    techs = techniques_for(vuln_class)
    by_tier = {t: [x for x in techs if x["tier"] == t] for t in TIERS}
    recorded = 0
    if full:
        # satisfy every tier minimum, then top up to the overall gate minimum
        chosen = []
        for tier, items in by_tier.items():
            chosen += items[:TIER_MIN.get(tier, 1)]
        extra = [t for t in techs if t not in chosen]
        chosen += extra[: max(0, GATE_MIN_TOTAL + 3 - len(chosen))]
        for i, t in enumerate(chosen):
            status = "vulnerable" if (hit and i == 0) else "tested"
            store.record_attempt(project, subject=subject, vuln_class=vuln_class,
                                 technique_id=t["id"], tier=t["tier"], status=status,
                                 agent="idor-expert", payload=(t["payloads"] or [""])[0])
            recorded += 1
    else:
        for t in by_tier["basic"][:4]:
            store.record_attempt(project, subject=subject, vuln_class=vuln_class,
                                 technique_id=t["id"], tier="basic", status="tested",
                                 agent="ssrf-expert", payload=(t["payloads"] or [""])[0])
            recorded += 1
    return recorded
