"""Authenticated API for the per-user firewall simulation lab."""

from threading import Lock
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import get_current_user, require_writer
from app.core.rate_limit import rate_limit
from app.firewall.engine import FirewallEngine
from app.models.models import User


router = APIRouter(prefix="/api/firewall", tags=["firewall"])
_engines: dict[int, FirewallEngine] = {}
_engines_lock = Lock()


class PacketIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_ip: str = Field(min_length=1, max_length=45)
    destination_ip: str = Field(min_length=1, max_length=45)
    protocol: Literal["TCP", "UDP", "ICMP"]
    direction: Literal["INBOUND", "OUTBOUND"]
    source_port: int = Field(default=51514, ge=0, le=65535)
    destination_port: int = Field(default=443, ge=0, le=65535)
    size_bytes: int = Field(default=512, ge=1, le=65535)


class RuleIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=64)
    action: Literal["ALLOW", "DENY"]
    priority: int = Field(ge=1, le=9999)
    direction: Literal["ANY", "INBOUND", "OUTBOUND"] = "ANY"
    protocol: Literal["ANY", "TCP", "UDP", "ICMP"] = "ANY"
    source: str = Field(default="*", max_length=45)
    destination: str = Field(default="*", max_length=45)
    ports: str = Field(default="*", max_length=64)
    description: str = Field(default="", max_length=180)


def _engine(user: User) -> FirewallEngine:
    # The lab is isolated per account and intentionally kept in memory for this milestone.
    with _engines_lock:
        engine = _engines.get(user.id)
        if engine is None:
            engine = FirewallEngine()
            _engines[user.id] = engine
        return engine


@router.get("/state")
def state(user: User = Depends(get_current_user)):
    return _engine(user).state()


@router.post("/packets", dependencies=[Depends(rate_limit("firewall", 120, 60))])
def inspect_packet(data: PacketIn, user: User = Depends(require_writer)):
    engine = _engine(user)
    try:
        result = engine.inspect(data.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"result": result, "state": engine.state()}


@router.post("/demo", dependencies=[Depends(rate_limit("firewall", 30, 60))])
def run_demo(user: User = Depends(require_writer)):
    engine = _engine(user)
    results = engine.run_demo()
    return {"results": results, "state": engine.state()}


@router.post("/rules", status_code=201, dependencies=[Depends(rate_limit("firewall", 60, 60))])
def add_rule(data: RuleIn, user: User = Depends(require_writer)):
    engine = _engine(user)
    try:
        rule = engine.add_rule(data.model_dump())
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"rule": rule, "state": engine.state()}


@router.delete("/rules/{rule_id}", status_code=204)
def remove_rule(rule_id: str, user: User = Depends(require_writer)):
    if not rule_id or len(rule_id) > 64:
        raise HTTPException(404, "Rule not found.")
    try:
        _engine(user).remove_rule(rule_id)
    except KeyError as exc:
        raise HTTPException(404, "Rule not found.") from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    return Response(status_code=204)


@router.post("/reset", dependencies=[Depends(rate_limit("firewall", 10, 60))])
def reset(user: User = Depends(require_writer)):
    with _engines_lock:
        _engines[user.id] = FirewallEngine()
        engine = _engines[user.id]
    return {"state": engine.state()}
