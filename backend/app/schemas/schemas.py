import re
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, PlainSerializer, field_validator

UTCDatetime = Annotated[datetime, PlainSerializer(lambda d: d.isoformat() + "Z", return_type=str)]
Status = Literal["New", "Investigating", "Resolved", "False Positive"]
Role = Literal["admin", "analyst", "viewer"]


class RegisterIn(BaseModel):
    email: EmailStr
    username: str = Field(min_length=3, max_length=30, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=8, max_length=128)

    @field_validator("password")
    @classmethod
    def strong(cls, v: str) -> str:
        if not re.search(r"[A-Za-z]", v) or not re.search(r"\d", v):
            raise ValueError("Password must contain at least one letter and one number.")
        return v


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    email: str
    username: str
    role: str
    is_active: bool
    created_at: UTCDatetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    event_id: str
    analysis_id: int
    timestamp: UTCDatetime
    src_ip: str
    dst_ip: str
    protocol: str
    category: str
    severity: str
    reason: str
    status: str
    detection_method: str
    rule_id: str
    source_type: str
    evidence: dict
    updated_at: UTCDatetime


class AlertListOut(BaseModel):
    items: list[AlertOut]
    total: int


class AlertPatch(BaseModel):
    status: Status


class AnalysisListItem(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    title: str
    source_type: str
    total_packets: int
    total_bytes: int
    duration: float
    normal_packets: int
    suspicious_packets: int
    attack_packets: int
    alert_count: int
    engine: dict
    created_at: UTCDatetime


class AnalysisOut(AnalysisListItem):
    sha256: str | None
    file_size: int
    summary: dict


class SimulateIn(BaseModel):
    scenario: Literal["normal", "port_scan", "ddos", "brute_force", "mixed"]


class LiveCaptureIn(BaseModel):
    interface: str = Field(min_length=1, max_length=100)
    duration_seconds: int = Field(ge=1, le=600)
    max_packets: int = Field(default=5000, ge=1, le=100_000)
    authorized: bool


class AdminUserOut(UserOut):
    analysis_count: int = 0


class RoleIn(BaseModel):
    role: Role


class LogOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str
    action: str
    detail: str
    level: str
    created_at: UTCDatetime
