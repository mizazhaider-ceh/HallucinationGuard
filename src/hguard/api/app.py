"""HallucinationGuard REST API, realtime feed and dashboard host.

    uvicorn hguard.api.app:app --port 8101
"""
from __future__ import annotations

import asyncio
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

try:
    from fastapi import (FastAPI, HTTPException, Query, WebSocket,
                         WebSocketDisconnect)
    from fastapi.responses import FileResponse, PlainTextResponse
    from fastapi.staticfiles import StaticFiles
    from pydantic import BaseModel
except ImportError as e:  # pragma: no cover
    raise SystemExit("API needs FastAPI: pip install 'hguard[api]'") from e

from hguard.core.schema import (claim_kinds, grades, node_types, relation_types)
from hguard.core.store import ClaimStore, StoreError
from hguard.verify.coverage import coverage as cov
from hguard.verify.coverage import coverage_overview
from hguard.verify.engine import verify_all, verify_claim
from hguard.verify.experts import agent_protocol, expert_brief
from hguard.verify.techniques import known_classes, techniques_for

WEB = Path(__file__).parent.parent / "web"
store = ClaimStore()
app = FastAPI(title="HallucinationGuard", version="0.1.0",
              description="Evidence-grounded verification of AI security claims + deep-testing enforcement")


class Hub:
    def __init__(self) -> None:
        self._rooms: dict[str, set[WebSocket]] = defaultdict(set)

    async def join(self, project: str, ws: WebSocket) -> None:
        await ws.accept()
        self._rooms[project].add(ws)

    def leave(self, project: str, ws: WebSocket) -> None:
        self._rooms[project].discard(ws)

    async def publish(self, project: str, event: dict) -> None:
        event = {"ts": datetime.now(timezone.utc).isoformat(), **event}
        for ws in list(self._rooms.get(project, ())):
            try:
                await ws.send_json(event)
            except Exception:
                self.leave(project, ws)


hub = Hub()


def _ensure(project: str) -> str:
    store.ensure_project(project)
    return project


def _guard(fn, *a, **k):
    try:
        return fn(*a, **k)
    except StoreError as e:
        raise HTTPException(status_code=400, detail=str(e))


class ClaimIn(BaseModel):
    kind: str = "vulnerability"
    subject: str
    assertion: str
    vuln_class: str = ""
    source: str | None = None
    source_kind: str = "agent"
    target_url: str = ""
    method: str = ""
    confidence_claimed: float = 0.5
    attributes: dict | None = None


class EvidenceIn(BaseModel):
    claim_id: str | None = None
    kind: str = "assertion"
    content: dict = {}
    replayable: bool = False
    meta: dict | None = None


class AttemptIn(BaseModel):
    subject: str
    vuln_class: str
    technique_id: str
    tier: str = "basic"
    status: str = "tested"
    agent: str = ""
    payload: str = ""


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": "0.1.0"}


@app.get("/api/schema")
def schema() -> dict:
    return {"grades": grades(), "claim_kinds": claim_kinds(), "node_types": node_types(),
            "relation_types": relation_types(), "classes": known_classes()}


@app.get("/api/{project}/stats")
def stats(project: str) -> dict:
    return store.stats(_ensure(project))


@app.get("/api/{project}/posture")
def posture(project: str) -> dict:
    return store.posture(_ensure(project))


@app.get("/api/{project}/claims")
def claims(project: str, grade: str = "", vuln_class: str = "", source: str = "",
           status: str = "", limit: int = Query(1000, le=10000)) -> list[dict]:
    return store.list_claims(_ensure(project), grade=grade or None, vuln_class=vuln_class or None,
                             source=source or None, status=status or None, limit=limit)


@app.get("/api/{project}/claims/{claim_id}")
def claim(project: str, claim_id: str) -> dict:
    d = store.get_claim(_ensure(project), claim_id)
    if d is None:
        raise HTTPException(status_code=404, detail="claim not found")
    return d


@app.post("/api/{project}/claims")
async def add_claim(project: str, body: ClaimIn) -> dict:
    d = _guard(store.add_claim, _ensure(project), **body.model_dump())
    await hub.publish(project, {"event": "claim.added", "assertion": body.assertion,
                                "vuln_class": body.vuln_class})
    return d


@app.post("/api/{project}/evidence")
def add_evidence(project: str, body: EvidenceIn) -> dict:
    return _guard(store.add_evidence, _ensure(project), **body.model_dump())


@app.post("/api/{project}/verify")
async def verify(project: str, claim_id: str = "", live: bool = False) -> dict:
    _ensure(project)
    if claim_id:
        try:
            v = verify_claim(store, project, claim_id, live=live)
        except ValueError as e:
            raise HTTPException(status_code=404, detail=str(e))
        await hub.publish(project, {"event": "verdict", "claim_id": claim_id, "grade": v["grade"]})
        return v
    res = verify_all(store, project, live=live)
    p = store.posture(project)
    await hub.publish(project, {"event": "verified.all", "by_grade": res["by_grade"],
                                "trust_score": p["trust_score"]})
    return res


@app.get("/api/{project}/sources")
def sources(project: str) -> list[dict]:
    return store.source_reliability(_ensure(project))


@app.get("/api/{project}/graph")
def graph(project: str) -> dict:
    return store.graph(_ensure(project))


@app.get("/api/{project}/coverage")
def coverage(project: str, subject: str = "", vuln_class: str = "") -> dict:
    _ensure(project)
    if subject and vuln_class:
        return cov(project, subject, vuln_class)
    return coverage_overview(project)


@app.post("/api/{project}/attempt")
async def attempt(project: str, body: AttemptIn) -> dict:
    d = _guard(store.record_attempt, _ensure(project), **body.model_dump())
    c = cov(project, body.subject, body.vuln_class)
    await hub.publish(project, {"event": "attempt", "subject": body.subject,
                                "vuln_class": body.vuln_class, "covered": c["covered"],
                                "can_conclude": c["can_conclude"]})
    return {"attempt": d, "coverage": {"covered": c["covered"], "total": c["total_techniques"],
                                       "can_conclude": c["can_conclude"]}}


@app.get("/api/experts/{vuln_class}")
def experts(vuln_class: str) -> dict:
    return expert_brief(vuln_class)


@app.get("/api/techniques/{vuln_class}")
def techniques(vuln_class: str, tier: str = "") -> dict:
    rows = techniques_for(vuln_class)
    if tier:
        rows = [t for t in rows if t["tier"] == tier]
    return {"vuln_class": vuln_class, "count": len(rows), "techniques": rows}


@app.get("/api/protocol", response_class=PlainTextResponse)
def protocol() -> str:
    return agent_protocol()


@app.websocket("/ws/{project}")
async def ws(websocket: WebSocket, project: str) -> None:
    await hub.join(project, websocket)
    try:
        await websocket.send_json({"event": "connected", "project": project,
                                   "ts": datetime.now(timezone.utc).isoformat()})
        while True:
            try:
                await asyncio.wait_for(websocket.receive_text(), timeout=25)
            except asyncio.TimeoutError:
                await websocket.send_json({"event": "ping"})
    except WebSocketDisconnect:
        pass
    finally:
        hub.leave(project, websocket)


if (WEB / "assets").exists():
    app.mount("/assets", StaticFiles(directory=WEB / "assets"), name="assets")

if WEB.exists():
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB / "index.html")


def main() -> None:  # pragma: no cover
    import uvicorn
    from hguard.config import settings
    uvicorn.run("hguard.api.app:app", host=settings.api_host, port=settings.api_port)


if __name__ == "__main__":  # pragma: no cover
    main()
