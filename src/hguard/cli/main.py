"""HallucinationGuard CLI.

    hguard ingest --from jsgraph --url http://127.0.0.1:8099 -p hunt
    hguard verify -p hunt --live
    hguard claims -p hunt --grade false-positive
    hguard posture -p hunt
    hguard sources -p hunt
    hguard coverage "id on GET /api/users" IDOR -p hunt
    hguard expert IDOR
    hguard techniques SSRF
    hguard protocol
    hguard serve
"""
from __future__ import annotations

import json
import os

try:
    import typer
except ImportError:  # pragma: no cover
    raise SystemExit("CLI needs typer: pip install 'hguard[cli]'")

from hguard.core.store import ClaimStore

app = typer.Typer(no_args_is_help=True, add_completion=False,
                  help="HallucinationGuard - verify AI security claims and enforce deep testing")


def _store() -> ClaimStore:
    return ClaimStore()


def _p(p: str) -> str:
    return p or os.environ.get("HGUARD_PROJECT", "default")


def _out(data) -> None:
    typer.echo(json.dumps(data, indent=2, default=str))


@app.command()
def seed(project: str = typer.Option("demo", "--project", "-p")):
    """Load a self-contained demo dataset (claims, evidence, attempts)."""
    from hguard.seed import seed_demo
    s = _store(); p = _p(project)
    _out(seed_demo(s, p))


@app.command()
def verify(claim_id: str = typer.Argument("", help="one claim, or empty for all"),
           live: bool = typer.Option(False, "--live", help="replay evidence over the network"),
           project: str = typer.Option("", "--project", "-p")):
    """Grade a claim (or every claim) against its evidence."""
    from hguard.verify.engine import verify_all, verify_claim
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(verify_claim(s, p, claim_id, live=live) if claim_id else verify_all(s, p, live=live))


@app.command()
def claims(grade: str = typer.Option("", "--grade"), vuln_class: str = typer.Option("", "--class"),
           source: str = typer.Option("", "--source"), limit: int = 200,
           project: str = typer.Option("", "--project", "-p")):
    """List claims with their grade."""
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(s.list_claims(p, grade=grade or None, vuln_class=vuln_class or None,
                       source=source or None, limit=limit))


@app.command()
def claim(claim_id: str, project: str = typer.Option("", "--project", "-p")):
    """Inspect one claim with evidence, verdict and checks."""
    s = _store(); p = _p(project); s.ensure_project(p)
    d = s.get_claim(p, claim_id)
    if d is None:
        raise typer.BadParameter("claim not found")
    _out(d)


@app.command()
def posture(project: str = typer.Option("", "--project", "-p")):
    """Trust score, grade breakdown and source reliability."""
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(s.posture(p))


@app.command()
def sources(project: str = typer.Option("", "--project", "-p")):
    """Source reliability scoreboard: which agents/tools are right."""
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(s.source_reliability(p))


@app.command()
def coverage(subject: str, vuln_class: str, project: str = typer.Option("", "--project", "-p")):
    """Depth coverage and the conclude gate for a point under test."""
    from hguard.verify.coverage import coverage as cov
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(cov(p, subject, vuln_class))


@app.command()
def attempt(subject: str, vuln_class: str, technique_id: str,
            status: str = typer.Option("tested", "--status"),
            tier: str = typer.Option("basic", "--tier"),
            agent: str = typer.Option("cli", "--agent"),
            payload: str = typer.Option("", "--payload"),
            project: str = typer.Option("", "--project", "-p")):
    """Record a testing attempt (feeds the coverage gate)."""
    s = _store(); p = _p(project); s.ensure_project(p)
    _out(s.record_attempt(p, subject=subject, vuln_class=vuln_class, technique_id=technique_id,
                          tier=tier, status=status, agent=agent, payload=payload))


@app.command()
def expert(vuln_class: str):
    """Print the expert sub-agent brief for a vulnerability class."""
    from hguard.verify.experts import expert_brief
    _out(expert_brief(vuln_class))


@app.command()
def techniques(vuln_class: str, tier: str = typer.Option("", "--tier")):
    """List the techniques for a vulnerability class (100+ for major classes)."""
    from hguard.verify.techniques import techniques_for
    rows = techniques_for(vuln_class)
    if tier:
        rows = [t for t in rows if t["tier"] == tier]
    _out({"vuln_class": vuln_class, "count": len(rows), "techniques": rows})


@app.command()
def protocol():
    """Print the standing agent protocol every agent/subagent must follow."""
    from hguard.verify.experts import agent_protocol
    typer.echo(agent_protocol())


@app.command()
def serve(host: str = "", port: int = 0):
    """Run the API + dashboard."""
    import uvicorn
    from hguard.config import settings
    uvicorn.run("hguard.api.app:app", host=host or settings.api_host,
                port=port or settings.api_port)


if __name__ == "__main__":  # pragma: no cover
    app()
