"""Expert sub-agent brief generator.

For each vulnerability class this emits a complete, framework-agnostic brief an
orchestrator can load into a dedicated specialist subagent - an IDOR expert, an
SSRF expert, and so on - that knows 100+ techniques for its class, the payloads
to use, the depth tiers it must cover, the critical-thinking questions to ask,
and the hard rule to share everything through the graph. Any agent and any
subagent loads the same brief and writes attempts back to the same store.
"""
from __future__ import annotations

from hguard.verify.techniques import (TIER_LABEL, TIERS, canonical,
                                       techniques_for, tier_breakdown)

PERSONA = {
    "IDOR": "a world-class IDOR / broken-object-level-authorization specialist",
    "SSRF": "a world-class SSRF specialist who thinks in internal network reachability",
    "XSS": "a world-class XSS specialist fluent in every injection context and CSP bypass",
    "SQLi": "a world-class SQL injection specialist",
    "SSTI": "a world-class template-injection specialist",
    "Command Injection": "a world-class command-injection specialist",
    "Path Traversal": "a world-class path-traversal / LFI specialist",
    "Open Redirect": "a world-class open-redirect specialist who chains to token theft",
    "JWT": "a world-class JWT / token specialist",
    "GraphQL": "a world-class GraphQL security specialist",
    "Race Condition": "a world-class race-condition specialist",
    "Mass Assignment": "a world-class mass-assignment specialist",
}


def expert_brief(vuln_class: str) -> dict:
    canon = canonical(vuln_class)
    techs = techniques_for(canon)
    persona = PERSONA.get(canon, f"a world-class {canon} security specialist")
    by_tier = {}
    for tier in TIERS:
        items = [t for t in techs if t["tier"] == tier]
        if items:
            by_tier[tier] = {"label": TIER_LABEL[tier], "count": len(items),
                             "techniques": [{"id": t["id"], "name": t["name"],
                                             "payloads": t["payloads"][:4],
                                             "think": t["think"], "ref": t["ref"]}
                                            for t in items]}
    return {
        "vuln_class": canon, "persona": persona,
        "technique_count": len(techs), "tier_breakdown": tier_breakdown(canon),
        "mandate": _mandate(canon, len(techs)),
        "critical_thinking": _critical_thinking(canon),
        "shared_graph_rule": _SHARED_RULE,
        "tiers": by_tier,
    }


def _mandate(canon: str, n: int) -> list[str]:
    return [
        f"You are {PERSONA.get(canon, f'a world-class {canon} specialist')}. "
        f"You know {n}+ ways to find and prove {canon}.",
        "Test EVERY input point on the target for this class: every query and body "
        "parameter, every path segment, every header and cookie, every nested JSON "
        "field, every file field. Not just the obvious one.",
        "Cover every depth tier before you stop: basic probes, filter/WAF bypasses, "
        "advanced methods, chaining with other findings, research of the stack's "
        "known issues, and an exploitation PoC. Out-of-band where the case is blind.",
        "Pull payloads from the local PayloadsAllTheThings corpus and adapt them to "
        "the exact context; craft your own when the corpus does not fit.",
        "Record every attempt as an Attempt in the graph with its payload and the "
        "captured request/response evidence. Never claim a result without replayable "
        "evidence - unproven claims are graded 'unverified' and block the work.",
        "You may not conclude 'done' for a point until the coverage gate for it is "
        "green. Read the coverage before you stop.",
    ]


def _critical_thinking(canon: str) -> list[str]:
    base = [
        "What assumption is this defense making, and how do I break that assumption?",
        "Where else does this identifier / value appear, and does that leak or weaken it?",
        "If the obvious payload is blocked, what does the block tell me about the filter?",
        "What is the real business impact, and which other finding would amplify it to critical?",
        "If I can't see the result, how do I confirm it out-of-band instead of guessing?",
        "Has this exact stack and version been exploited before? Adapt the public PoC and verify here.",
    ]
    return base


_SHARED_RULE = (
    "All agents and subagents share one graph. Before testing, read existing "
    "Attempts and Claims for this point so you never repeat finished work. After "
    "testing, write your Attempts, Evidence and Claims back immediately. Treat the "
    "coverage gate as the single source of truth for whether a point is done."
)


def agent_protocol() -> str:
    """The standing instruction every agent/subagent in the OS must follow."""
    return (
        "# HallucinationGuard Agent Protocol (load in every agent and subagent)\n\n"
        "1. For each point under test (parameter / endpoint / target) and vulnerability "
        "class, GET the coverage from HallucinationGuard before concluding.\n"
        "2. Load the matching expert brief and work its technique list across ALL depth "
        "tiers - basic, bypass, advanced, chaining, research, exploit, out-of-band.\n"
        "3. Test every input point, not just the obvious parameter.\n"
        "4. Use payloads from PayloadsAllTheThings and craft your own; record each attempt "
        "(technique_id, payload, status) with captured request/response evidence.\n"
        "5. Submit findings as Claims with evidence. A claim without replayable evidence is "
        "graded 'unverified' and does not count.\n"
        "6. You may NOT report a point 'done' until its coverage gate is green and its claims "
        "are graded evidence-backed.\n"
        "7. Share everything through the graph so the whole team's agents build on each other.\n"
    )
