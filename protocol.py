"""Shared protocol encoding/decoding and configuration parsing for EX3-RUDP."""

from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

PROTO_NAME = "EX3-RUDP"
MAX_RWND_PACKETS = 64

MSG_SYN = "SYN"
MSG_SYN_ACK = "SYN_ACK"
MSG_ACK = "ACK"
MSG_DATA = "DATA"
MSG_FIN = "FIN"
MSG_FIN_ACK = "FIN_ACK"

VALID_MSG_TYPES = {
    MSG_SYN,
    MSG_SYN_ACK,
    MSG_ACK,
    MSG_DATA,
    MSG_FIN,
    MSG_FIN_ACK,
}


@dataclass
class RunConfig:
    """Configuration for a client transfer run (from config file or interactive input)."""

    message_path: str = "./input.txt"
    maximum_msg_size: int = 400
    window_size: int = 4
    timeout: float = 5.0
    dynamic_message_size: bool = False
    cc: str = "cubic"  # "none", "cubic", or "compound"
    loss_prob: float = 0.02
    delay_ms: float = 50.0
    jitter_ms: float = 10.0
    seed: Optional[int] = 42
    rwnd: int = MAX_RWND_PACKETS
    drop_seqs: List[int] = field(default_factory=list)
    host: str = "127.0.0.1"
    port: int = 5555


def make_packet(
    msg_type: str,
    seq: int = 0,
    ack: int = -1,
    payload: bytes = b"",
    max_msg_size: Optional[int] = None,
    rwnd: Optional[int] = None,
    dynamic_msg_size: Optional[bool] = None,
    total_bytes: Optional[int] = None,
    ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Construct a structured EX3-RUDP packet dictionary."""
    if msg_type not in VALID_MSG_TYPES:
        raise ValueError(f"Unsupported message type: {msg_type}")

    pkt: Dict[str, Any] = {
        "proto": PROTO_NAME,
        "type": msg_type,
        "seq": int(seq),
        "ack": int(ack),
        "payload_len": len(payload),
        "ts": float(ts if ts is not None else time.time()),
    }

    if msg_type == MSG_DATA:
        pkt["payload_b64"] = base64.b64encode(payload).decode("ascii")
    if max_msg_size is not None:
        pkt["max_msg_size"] = int(max_msg_size)
    if rwnd is not None:
        pkt["rwnd"] = min(MAX_RWND_PACKETS, max(1, int(rwnd)))
    if dynamic_msg_size is not None:
        pkt["dynamic_msg_size"] = bool(dynamic_msg_size)
    if total_bytes is not None:
        pkt["total_bytes"] = int(total_bytes)

    return pkt


def encode_packet(pkt: Dict[str, Any]) -> bytes:
    """Serialize a packet dictionary to compact UTF-8 JSON bytes for UDP transmission."""
    return json.dumps(pkt, separators=(",", ":")).encode("utf-8")


def decode_packet(raw_bytes: bytes) -> Optional[Dict[str, Any]]:
    """Decode raw UDP payload bytes into an EX3-RUDP packet dict, or None if invalid."""
    try:
        obj = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(obj, dict):
        return None
    if obj.get("proto") != PROTO_NAME:
        return None
    if obj.get("type") not in VALID_MSG_TYPES:
        return None
    return obj


def extract_payload(pkt: Dict[str, Any]) -> bytes:
    """Decode base64 payload bytes from a DATA packet."""
    b64 = pkt.get("payload_b64", "")
    if not b64:
        return b""
    return base64.b64decode(b64.encode("ascii"))


def _parse_bool(val: str) -> bool:
    return val.strip().lower() in {"true", "1", "yes", "on"}


def parse_config_file(path: str | Path) -> RunConfig:
    """Parse an assignment input config file (key:value lines) into a RunConfig."""
    cfg = RunConfig()
    config_path = Path(path)
    text = config_path.read_text(encoding="utf-8")

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue

        # Split only on the first colon so Windows paths (e.g. C:\...) remain intact
        key_raw, val_raw = line.split(":", 1)
        key = key_raw.strip().lower().replace(" ", "_")
        val = val_raw.strip()
        if (len(val) >= 2) and (
            (val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")
        ):
            val = val[1:-1]

        if key == "message":
            cfg.message_path = val
        elif key in {"maximum_msg_size", "max_msg_size"}:
            cfg.maximum_msg_size = max(1, int(val))
        elif key == "window_size":
            cfg.window_size = max(1, int(val))
        elif key == "timeout":
            cfg.timeout = max(0.05, float(val))
        elif key in {"dynamic_message_size", "dynamic_msg_size"}:
            cfg.dynamic_message_size = _parse_bool(val)
        elif key == "cc":
            cc_val = val.lower()
            if cc_val not in {"none", "cubic", "compound"}:
                raise ValueError(f"Unsupported cc algorithm in config: {val}")
            cfg.cc = cc_val
        elif key == "loss_prob":
            cfg.loss_prob = max(0.0, min(1.0, float(val)))
        elif key == "delay_ms":
            cfg.delay_ms = max(0.0, float(val))
        elif key == "jitter_ms":
            cfg.jitter_ms = max(0.0, float(val))
        elif key == "seed":
            cfg.seed = None if val.lower() in {"none", ""} else int(val)
        elif key == "rwnd":
            cfg.rwnd = min(MAX_RWND_PACKETS, max(1, int(val)))
        elif key == "drop_seqs":
            cfg.drop_seqs = [int(x.strip()) for x in val.split(",") if x.strip()]
        elif key == "host":
            cfg.host = val
        elif key == "port":
            cfg.port = int(val)

    return cfg
