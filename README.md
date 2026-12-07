<div align="center">

<img src="src/hguard/web/assets/logo-mark.svg" width="88" alt="HallucinationGuard"/>

# HallucinationGuard

**Verify, then trust.** Evidence-grounded verification of AI security claims, plus an enforcement engine that makes AI agents test exhaustively before they are allowed to conclude anything.

</div>

<div align="center">
<img src="docs/img/overview.png" width="880" alt="HallucinationGuard overview dashboard"/>
</div>

---

## Why this exists

An AI agent doing security work produces two kinds of failure that cost you time and credibility:

1. **It hallucinates findings.** It reports an IDOR that is actually identical responses, an XSS that is reflected into a JSON body, a hardcoded secret that is `your_api_key_here`. Model confidence says 90%. The bug does not exist.
2. **It stops too early.** It fires five payloads, gets a clean response, and declares the parameter safe. It never tried a WAF bypass, never chained, never read the CVE, never reached for an out-of-band channel.

HallucinationGuard attacks both. Every claim an agent makes is **graded against the evidence behind it**, never against how sure the model sounds. And before any agent may conclude "done" on a point, a **coverage gate** forces it through every depth tier of testing, with real payloads, across 88 vulnerability classes.

It is a standalone tool. No external services, no network dependency, offline-safe by default. SQLite on disk, one FastAPI process, one dashboard.

---

## The two halves

### 1. Verification: grade claims against evidence

Every claim gets one of five grades, and the colour follows it everywhere in the UI:

| Grade | Meaning |
|-------|---------|
| 🟢 **evidence-backed** | Sufficient evidence, reproduced, and neither contradicted nor refuted. The only grade you should act on. |
| 🟡 **partially-supported** | Real signal, but not reproduced or not fully sufficient. A lead, not a finding. |
| ⚪ **unverified** | A bare assertion with no evidence attached. Most hallucinations die here. |
| 🟠 **contradicted** | The evidence actively disagrees with the claim (e.g. both IDOR identities got byte-identical responses). |
| 🔴 **false-positive** | A known refutation pattern fired: placeholder secret, JSON-context reflection, same-origin redirect, control-identical SSRF, identical-response IDOR. |

Grading runs four independent checks, shown in the claim panel:

- **Sufficiency** - does the *type* of evidence actually match the claim? Two identities for IDOR, an OOB hit for blind SSRF, a validated key for a live secret.
- **Reproducibility** - was it reproduced? Offline mode accepts repeated captures recorded in the evidence; live mode replays the exchange with httpx.
- **Contradiction** - does any evidence disagree with the assertion?
- **Adversarial refutation** - does a known false-positive pattern explain the result without a real bug?

**The anti-hallucination gate:** a claim reaches `evidence-backed` only if it is sufficient **and** reproduced **and** not contradicted **and** not refuted. Sufficient-but-not-reproduced tops out at `partially-supported`, by construction. Confidence alone can never promote a claim.

<div align="center">
<img src="docs/img/claim-detail.png" width="880" alt="Claim verification panel"/>
</div>

### 2. Enforcement: make the agent test everything

For every point under test (a parameter, an endpoint, a whole target) and every vulnerability class, HallucinationGuard tracks which techniques have been attempted across seven depth tiers:

`basic` → `bypass` → `advanced` → `chaining` → `research` → `exploit` → `oob`

An agent may not conclude until **every tier is exercised to its minimum** and an overall floor of distinct techniques is met. One agent's attempts count for the whole team, because all agents and subagents share the same graph. The gate tells a blocked agent exactly what to try next, with payloads.

<div align="center">
<img src="docs/img/coverage-detail.png" width="880" alt="Coverage gate with next techniques"/>
</div>

---

## The technique catalog

**88 vulnerability classes, each with 100+ concrete techniques spanning all seven tiers** (minimum 110 per class). Techniques are seeded from the local [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) mirror at runtime (never loaded into an agent's context), then expanded with 16 bypass transforms and their compositions. Each technique carries a payload, a one-line "what to think about" prompt, and a source reference.

Browse any class by tier in the **Techniques** view, or load a class into a dedicated specialist through **Expert Briefs**.

### Expert sub-agents

Each class gets an expert persona and brief: "an IDOR specialist fluent in 100+ methods across every tier." The brief ships the full technique set, a mandate, and a critical-thinking framework (every parameter, every point, what would disprove this). Load one into a subagent; the brief tells it to write every attempt back to the shared graph so the coverage gate sees the work.

<div align="center">
<img src="docs/img/experts.png" width="880" alt="Expert brief"/>
</div>

---

## Source reliability scoreboard

Because every claim is graded and every claim has a source, HallucinationGuard can tell you **which agents and tools are trustworthy**. Reliability is the share of a source's graded claims that held up as evidence-backed. The agent that filed three false positives scores 0.0; the one whose findings all verified scores 1.0. Point your trust where the record earns it.

<div align="center">
<img src="docs/img/sources.png" width="880" alt="Source reliability scoreboard"/>
</div>

---

## Quickstart

```bash
cd HallucinationGuard
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[all]"

# build a demo project that exercises every grade and the coverage gate
hguard seed --project demo

# launch the dashboard + API + realtime feed on http://127.0.0.1:8101
hguard serve
# then open http://127.0.0.1:8101/?project=demo
```

### CLI

```bash
hguard claims --project demo              # list claims with grades
hguard claim <id> --project demo          # one claim: verdict, checks, evidence
hguard verify --project demo              # re-grade everything
hguard posture --project demo             # trust score + grade breakdown
hguard sources --project demo             # reliability scoreboard
hguard coverage --project demo "id on GET /x" IDOR   # gate state for a point
hguard techniques IDOR                    # the full 100+ technique catalog
hguard expert IDOR                        # the specialist brief
hguard protocol                           # the standing agent instruction
hguard serve                              # dashboard + realtime
```

### REST + realtime

| Endpoint | Purpose |
|----------|---------|
| `GET /api/{project}/posture` | trust score, grade and class breakdown, sources |
| `GET /api/{project}/claims` | all claims with latest grade |
| `GET /api/{project}/claims/{id}` | verdict, checks, evidence for one claim |
| `POST /api/{project}/claims` | submit a claim (unverified until evidence attached) |
| `POST /api/{project}/evidence` | attach evidence to a claim |
| `POST /api/{project}/verify` | grade one claim or the whole project |
| `GET /api/{project}/coverage` | coverage gate: overview or one point |
| `POST /api/{project}/attempt` | record a technique attempt (feeds the gate) |
| `GET /api/{project}/sources` | reliability scoreboard |
| `GET /api/experts/{class}` | specialist brief for a class |
| `GET /api/techniques/{class}` | the technique catalog for a class |
| `WS /ws/{project}` | realtime feed: verdicts, attempts, new claims |

The dashboard streams every verdict, attempt and new claim over the WebSocket, so the trust score and the gate update live as a run progresses.

---

## How agents plug in

HallucinationGuard is the shared memory and the referee for a team of security agents. The intended loop:

1. An agent (or a per-class expert subagent) tests a point and records each attempt with `POST /attempt`. The shared graph means no agent repeats another's work.
2. When it believes it found something, it files a claim with evidence via `POST /claims` + `POST /evidence`.
3. HallucinationGuard grades the claim. If the evidence does not hold, the claim never reaches evidence-backed, no matter how confident the agent was.
4. The coverage gate refuses to let the agent conclude the point until every depth tier is satisfied, and hands it the next techniques to try.
5. The scoreboard records which agents produce findings that survive verification.

`hguard protocol` prints the standing instruction to drop into every agent and subagent so this loop is binding.

---

## Resource and honesty doctrine

Payloads and techniques from the catalog are **investigation leads, never confirmed vulnerabilities**. A payload existing in a repository is not proof it works against a target. Nothing is reported as verified until it has been executed and reproduced against the actual asset, and the exchange captured as evidence. No destructive or denial-of-service testing against live targets. Discovered credentials are never used beyond authorized scope. The whole point of this tool is that a claim is only as good as the evidence you can show for it.

---

## Project layout

```
src/hguard/
  core/        schema (grades, confidence), ORM models, claim store
  verify/      techniques (the 88-class catalog), coverage gate,
               experts, engine (grading + the four checks)
  api/         FastAPI app, realtime hub, dashboard host
  web/         single-page dashboard (dark + light)
  cli/         Typer CLI
  seed.py      self-contained demo dataset
tests/         grading, catalog, coverage gate, experts, store
```

Run the tests:

```bash
pip install -e ".[dev]"
pytest -q
```
