"""Schema: the verdict taxonomy, claim kinds, evidence kinds, confidence math.

HallucinationGuard grades a claim against the evidence behind it. The grading
vocabulary and the rules that bind a grade to what the evidence actually shows
live here, so the whole engine shares one definition of "verified".
"""
from __future__ import annotations

from enum import Enum


class Grade(str, Enum):
    """The verdict taxonomy. Ordered weakest to strongest support."""
    FALSE_POSITIVE = "false-positive"        # a refutation held: the claim is wrong
    CONTRADICTED = "contradicted"            # evidence conflicts with the claim
    UNVERIFIED = "unverified"                # a hypothesis; no sufficient evidence yet
    PARTIALLY_SUPPORTED = "partially-supported"  # some evidence, not reproduced/complete
    EVIDENCE_BACKED = "evidence-backed"      # sufficient + reproduced + unrefuted


GRADE_RANK = {
    Grade.FALSE_POSITIVE: 0, Grade.CONTRADICTED: 1, Grade.UNVERIFIED: 2,
    Grade.PARTIALLY_SUPPORTED: 3, Grade.EVIDENCE_BACKED: 4,
}
GRADE_COLOR = {
    Grade.EVIDENCE_BACKED: "#3fb950", Grade.PARTIALLY_SUPPORTED: "#e3b341",
    Grade.UNVERIFIED: "#6b7785", Grade.CONTRADICTED: "#fb8500",
    Grade.FALSE_POSITIVE: "#f85149",
}


class ClaimKind(str, Enum):
    """What a claim asserts. Drives which checks and evidence are required."""
    VULN = "vulnerability"          # e.g. IDOR on /api/users
    SECRET = "secret-exposure"      # a live credential
    EXISTENCE = "asset-existence"   # subdomain/endpoint exists
    RESOLUTION = "dns-resolution"   # host resolves to an IP
    REACHABILITY = "reachability"   # endpoint is reachable / returns status
    TECH = "technology"             # a technology/version is in use
    GENERIC = "generic"


class EvidenceKind(str, Enum):
    HTTP_EXCHANGE = "http_exchange"   # request + response pair (replayable)
    DNS_RECORD = "dns_record"         # a resolution result (replayable)
    DIFF = "diff"                     # a before/after change
    FILE_SNIPPET = "file_snippet"     # file + line + code
    TOOL_OUTPUT = "tool_output"       # raw output of a scanner
    SCREENSHOT = "screenshot"         # a rendered capture
    ASSERTION = "assertion"           # bare claim, no artifact (weakest)


class NodeType(str, Enum):
    CLAIM = "claim"
    EVIDENCE = "evidence"
    VERDICT = "verdict"
    SOURCE = "source"
    SUBJECT = "subject"


class RelationType(str, Enum):
    HAS_EVIDENCE = "HAS_EVIDENCE"
    HAS_VERDICT = "HAS_VERDICT"
    MADE_BY = "MADE_BY"
    ABOUT = "ABOUT"
    SUPPORTED_BY = "SUPPORTED_BY"
    CONTRADICTED_BY = "CONTRADICTED_BY"
    DERIVED_FROM = "DERIVED_FROM"


class CheckCategory(str, Enum):
    SUFFICIENCY = "sufficiency"        # does the evidence type/shape match the claim?
    REPRODUCIBILITY = "reproducibility"  # does replaying the evidence confirm it?
    CONTRADICTION = "contradiction"    # does other evidence conflict?
    REFUTATION = "refutation"          # does a known false-positive pattern hold?


CLAIM_STATES = ["pending", "verified", "disputed"]


class Confidence:
    """Support scores in [0,1] with noisy-OR combination for independent signals."""
    GUESS = 0.3
    REPORTED = 0.5
    SUPPORTED = 0.7
    REPRODUCED = 0.9
    CROSS_CHECKED = 0.97

    @staticmethod
    def clamp(x: float) -> float:
        return max(0.0, min(1.0, float(x)))

    @staticmethod
    def combine(*values: float) -> float:
        """Noisy-OR: independent positive signals reinforce; never exceeds 1."""
        prod = 1.0
        for v in values:
            prod *= (1.0 - Confidence.clamp(v))
        return Confidence.clamp(1.0 - prod)


def grades() -> list[str]:
    return [g.value for g in Grade]


def claim_kinds() -> list[str]:
    return [k.value for k in ClaimKind]


def node_types() -> list[str]:
    return [n.value for n in NodeType]


def relation_types() -> list[str]:
    return [r.value for r in RelationType]
