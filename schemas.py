# schemas.py
from __future__ import annotations
from typing import Optional, Dict, Any
from pydantic import BaseModel, Field, field_validator

# ---------- WIRE (Kafka) SHAPES ----------

class PacketEventWire(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str = Field(pattern="^(TCP|UDP|ICMP|HTTP|HTTPS)$")
    size: int
    payload: str  # UTF-8 string (or Base64 fallback). No bytes on the wire.
    timestamp: float
    true_label: Optional[str] = Field(default=None, pattern="^(normal|attack)$")
    attack_type: Optional[str] = None

class AlertEventWire(BaseModel):
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    prediction: str = Field(pattern="^(attack|normal)$")
    confidence: float
    anomaly_score: float
    true_label: Optional[str] = Field(default=None, pattern="^(normal|attack)$")
    attack_type: Optional[str] = None
    model_details: Dict[str, Any] = {}

# ---------- APP (internal) SHAPES ----------
# Internally you may prefer bytes for payload.

class PacketEvent(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    size: int
    payload: bytes  # internal as bytes
    timestamp: float
    true_label: Optional[str] = None
    attack_type: Optional[str] = None

    @field_validator("protocol")
    @classmethod
    def check_proto(cls, v: str) -> str:
        allowed = {"TCP", "UDP", "ICMP", "HTTP", "HTTPS"}
        if v not in allowed:
            raise ValueError(f"Unsupported protocol: {v}")
        return v

class AlertEvent(BaseModel):
    ts: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    prediction: str  # "attack" | "normal"
    confidence: float
    anomaly_score: float
    true_label: Optional[str] = None
    attack_type: Optional[str] = None
    model_details: Dict[str, Any] = {}

# ---------- CONVERTERS (internal <-> wire) ----------

import base64

def _bytes_to_utf8_or_b64(b: bytes) -> str:
    """Try utf-8; fallback to base64 with 'b64:' prefix."""
    try:
        return b.decode("utf-8")
    except UnicodeDecodeError:
        return "b64:" + base64.b64encode(b).decode("ascii")

def _utf8_or_b64_to_bytes(s: str) -> bytes:
    if s.startswith("b64:"):
        return base64.b64decode(s[4:])
    return s.encode("utf-8", errors="ignore")

def to_wire_packet(p: PacketEvent) -> PacketEventWire:
    return PacketEventWire(
        src_ip=p.src_ip,
        dst_ip=p.dst_ip,
        src_port=p.src_port,
        dst_port=p.dst_port,
        protocol=p.protocol,
        size=p.size,
        payload=_bytes_to_utf8_or_b64(p.payload),
        timestamp=p.timestamp,
        true_label=p.true_label,
        attack_type=p.attack_type,
    )

def from_wire_packet(w: PacketEventWire) -> PacketEvent:
    return PacketEvent(
        src_ip=w.src_ip,
        dst_ip=w.dst_ip,
        src_port=w.src_port,
        dst_port=w.dst_port,
        protocol=w.protocol,
        size=w.size,
        payload=_utf8_or_b64_to_bytes(w.payload),
        timestamp=w.timestamp,
        true_label=w.true_label,
        attack_type=w.attack_type,
    )

def to_wire_alert(a: AlertEvent) -> AlertEventWire:
    return AlertEventWire(
        ts=a.ts,
        src_ip=a.src_ip,
        dst_ip=a.dst_ip,
        src_port=a.src_port,
        dst_port=a.dst_port,
        prediction=a.prediction,
        confidence=a.confidence,
        anomaly_score=a.anomaly_score,
        true_label=a.true_label,
        attack_type=a.attack_type,
        model_details=a.model_details or {},
    )

def from_wire_alert(w: AlertEventWire) -> AlertEvent:
    return AlertEvent(
        ts=w.ts,
        src_ip=w.src_ip,
        dst_ip=w.dst_ip,
        src_port=w.src_port,
        dst_port=w.dst_port,
        prediction=w.prediction,
        confidence=w.confidence,
        anomaly_score=w.anomaly_score,
        true_label=w.true_label,
        attack_type=w.attack_type,
        model_details=w.model_details or {},
    )
