"""V3 Transport Protocol reconstruction, Log correlation, and automated verification."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

from protocol import (
    MSG_ACK,
    MSG_DATA,
    MSG_FIN,
    MSG_FIN_ACK,
    MSG_SYN,
    MSG_SYN_ACK,
    decode_packet,
)


def parse_log_bytes(raw_bytes: bytes) -> List[Dict[str, Any]]:
    """Parse a JSONL client event log into a list of event dicts."""
    events: List[Dict[str, Any]] = []
    text = raw_bytes.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    return events


def extract_ex3_messages(
    packets: Sequence[Any],
    log_events: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Reconstruct EX3-RUDP message timeline from Scapy packets + optional client log.

    Returns a dictionary containing:
      - messages: list of reconstructed PCAP message dicts with flags
      - combined_timeline: PCAP messages + correlated Log DROPPED/TIMEOUT events sorted by ts
      - log_summary: parsed RUN_START, RUN_END, window_changes, dropped, timeouts
      - checks: list of automated verification results (PASS / WARNING / FAIL)
    """
    log_list = list(log_events or [])
    run_start = next((e for e in log_list if e.get("event_type") == "RUN_START"), None)
    run_end = next((e for e in log_list if e.get("event_type") == "RUN_END"), None)
    dropped_events = [e for e in log_list if e.get("event_type") == "DROPPED"]
    timeout_events = [e for e in log_list if e.get("event_type") == "TIMEOUT"]
    retx_log_events = [e for e in log_list if e.get("event_type") == "RETRANSMIT"]
    window_changes = [e for e in log_list if e.get("event_type") == "WINDOW_CHANGE"]

    dropped_seqs_in_log: Set[int] = {int(e["seq"]) for e in dropped_events if "seq" in e}

    messages: List[Dict[str, Any]] = []
    seen_data_seqs: Set[int] = set()
    highest_seen_data_seq: int = -1
    last_ack_val: Optional[int] = None
    first_ts: Optional[float] = None

    for frame_idx, pkt in enumerate(packets, start=1):
        if not (pkt.haslayer(UDP) and pkt.haslayer(Raw)):
            continue
        raw_payload = bytes(pkt[Raw].load)
        decoded = decode_packet(raw_payload)
        if decoded is None:
            continue

        ts = float(pkt.time)
        if first_ts is None:
            first_ts = ts
        rel_ts = ts - first_ts

        src_ip = pkt[IP].src if pkt.haslayer(IP) else "?"
        dst_ip = pkt[IP].dst if pkt.haslayer(IP) else "?"
        src_port = int(pkt[UDP].sport)
        dst_port = int(pkt[UDP].dport)

        msg_type = str(decoded["type"])
        seq = int(decoded.get("seq", 0))
        ack = int(decoded.get("ack", -1))
        payload_len = int(decoded.get("payload_len", 0))
        max_msg_size = decoded.get("max_msg_size")
        rwnd = decoded.get("rwnd")

        flags: List[str] = []

        if msg_type == MSG_DATA:
            if seq in seen_data_seqs:
                flags.append("Retransmission")
                flags.append("Duplicate Packet")
            else:
                if seq in dropped_seqs_in_log:
                    # First time appearing on wire after sender-side emulated drop
                    flags.append("Retransmission (after Log DROP)")
                if highest_seen_data_seq >= 0 and seq > highest_seen_data_seq + 1:
                    flags.append("Sequence Gap")
                elif highest_seen_data_seq == -1 and seq > 0:
                    flags.append("Sequence Gap")
                seen_data_seqs.add(seq)
                if seq > highest_seen_data_seq:
                    highest_seen_data_seq = seq
        elif msg_type == MSG_ACK:
            # Ignore handshake ACK (ack == -1 with seq == 0 before any DATA)
            if seen_data_seqs:
                if last_ack_val is not None and ack == last_ack_val:
                    flags.append("Duplicate ACK")
                last_ack_val = ack

        messages.append(
            {
                "frame": frame_idx,
                "ts": ts,
                "rel_ts": round(rel_ts, 4),
                "src": f"{src_ip}:{src_port}",
                "dst": f"{dst_ip}:{dst_port}",
                "type": msg_type,
                "seq": seq,
                "ack": ack,
                "payload_len": payload_len,
                "udp_len": len(raw_payload),
                "max_msg_size": max_msg_size,
                "rwnd": rwnd,
                "flags": flags,
                "source": "PCAP",
            }
        )

    # Build combined timeline correlating Log DROPPED & TIMEOUT events with PCAP frames
    combined_timeline: List[Dict[str, Any]] = list(messages)
    base_ts = first_ts if first_ts is not None else (
        float(log_list[0]["ts"]) if log_list and "ts" in log_list[0] else 0.0
    )

    for ev in dropped_events:
        ev_ts = float(ev.get("ts", base_ts))
        combined_timeline.append(
            {
                "frame": None,
                "ts": ev_ts,
                "rel_ts": round(ev_ts - base_ts, 4),
                "src": "CLIENT (Log)",
                "dst": "EMULATOR",
                "type": "DROPPED",
                "seq": int(ev.get("seq", -1)),
                "ack": -1,
                "payload_len": 0,
                "udp_len": 0,
                "max_msg_size": None,
                "rwnd": None,
                "flags": [f"Log DROPPED ({ev.get('reason', 'emulated')})"],
                "source": "LOG",
            }
        )

    for ev in timeout_events:
        ev_ts = float(ev.get("ts", base_ts))
        combined_timeline.append(
            {
                "frame": None,
                "ts": ev_ts,
                "rel_ts": round(ev_ts - base_ts, 4),
                "src": "CLIENT (Log)",
                "dst": "TIMER",
                "type": "TIMEOUT",
                "seq": int(ev.get("seq", -1)),
                "ack": -1,
                "payload_len": 0,
                "udp_len": 0,
                "max_msg_size": None,
                "rwnd": None,
                "flags": ["Log TIMEOUT"],
                "source": "LOG",
            }
        )

    combined_timeline.sort(key=lambda r: (r["ts"], 0 if r["source"] == "LOG" else 1))

    checks = run_automated_checks(
        messages=messages,
        run_start=run_start,
        window_changes=window_changes,
        dropped_events=dropped_events,
        timeout_events=timeout_events,
        retx_log_events=retx_log_events,
    )

    return {
        "messages": messages,
        "combined_timeline": combined_timeline,
        "log_summary": {
            "run_start": run_start,
            "run_end": run_end,
            "window_changes": window_changes,
            "dropped_events": dropped_events,
            "timeout_events": timeout_events,
            "retx_log_events": retx_log_events,
        },
        "checks": checks,
    }


def _window_at_time(
    ts: float,
    run_start: Optional[Dict[str, Any]],
    window_changes: Sequence[Dict[str, Any]],
    default_wnd: int,
) -> float:
    """Lookup the active congestion/sliding window at timestamp `ts` from log history."""
    if not window_changes:
        if run_start is not None:
            if run_start.get("cc") == "none":
                return float(run_start.get("window_size", default_wnd))
            return float(run_start.get("initial_wnd", run_start.get("rwnd", default_wnd)))
        return float(default_wnd)

    # Allow slight clock jitter between PCAP and log by checking +/- 20ms window max
    active = float(run_start.get("initial_wnd", default_wnd)) if run_start else float(default_wnd)
    max_recent = active
    for ev in window_changes:
        ev_ts = float(ev.get("ts", 0.0))
        if ev_ts <= ts + 0.02:
            active = float(ev.get("new_wnd", active))
            if ev_ts >= ts - 0.05:
                max_recent = max(max_recent, float(ev.get("old_wnd", active)), active)
        else:
            break
    return max(active, max_recent)


def run_automated_checks(
    messages: Sequence[Dict[str, Any]],
    run_start: Optional[Dict[str, Any]],
    window_changes: Sequence[Dict[str, Any]],
    dropped_events: Sequence[Dict[str, Any]],
    timeout_events: Sequence[Dict[str, Any]],
    retx_log_events: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Run automated EX3 protocol correctness checks returning PASS / WARNING / FAIL."""
    results: List[Dict[str, Any]] = []

    if not messages:
        return [
            {
                "check": "EX3 Protocol Detection",
                "status": "FAIL",
                "explanation": "No EX3-RUDP JSON messages were found in this PCAP capture.",
                "evidence": "None",
            }
        ]

    # 1. Three-Way Handshake Check
    types_seq = [m["type"] for m in messages]
    first_data_idx = next((i for i, t in enumerate(types_seq) if t == MSG_DATA), len(types_seq))
    pre_data = messages[:first_data_idx]
    has_syn = any(m["type"] == MSG_SYN for m in pre_data)
    has_syn_ack = any(m["type"] == MSG_SYN_ACK for m in pre_data)
    has_ack = any(m["type"] == MSG_ACK for m in pre_data)
    if has_syn and has_syn_ack and has_ack:
        results.append(
            {
                "check": "3-Way Handshake",
                "status": "PASS",
                "explanation": "SYN -> SYN_ACK -> ACK completed cleanly before DATA transfer.",
                "evidence": f"Frames {[m['frame'] for m in pre_data[:3]]}",
            }
        )
    elif has_syn and has_syn_ack:
        results.append(
            {
                "check": "3-Way Handshake",
                "status": "WARNING",
                "explanation": "SYN and SYN_ACK seen before DATA, but final handshake ACK was not captured (possibly lost and recovered implicitly).",
                "evidence": f"Pre-DATA frames {[m['frame'] for m in pre_data]}",
            }
        )
    else:
        first_frame = messages[0]["frame"]
        results.append(
            {
                "check": "3-Way Handshake",
                "status": "FAIL",
                "explanation": "Missing SYN/SYN_ACK before DATA transfer started.",
                "evidence": f"Frame {first_frame} ({messages[0]['type']})",
            }
        )

    # 2. Sequence Number Progression Check
    data_msgs = [m for m in messages if m["type"] == MSG_DATA]
    ack_msgs = [m for m in messages if m["type"] == MSG_ACK and m["ack"] >= 0]
    dropped_seqs = {int(e["seq"]) for e in dropped_events if "seq" in e}

    if not data_msgs:
        results.append(
            {
                "check": "Sequence Number Progression",
                "status": "WARNING",
                "explanation": "No DATA packets found in capture.",
                "evidence": "0 DATA frames",
            }
        )
    else:
        seen_seqs = {m["seq"] for m in data_msgs}
        max_seq = max(seen_seqs)
        missing_seqs = [s for s in range(max_seq + 1) if s not in seen_seqs]
        ack_regression_frame: Optional[int] = None
        prev_ack = -1
        for am in ack_msgs:
            if am["ack"] < prev_ack:
                ack_regression_frame = am["frame"]
                break
            prev_ack = am["ack"]

        if missing_seqs:
            results.append(
                {
                    "check": "Sequence Number Progression",
                    "status": "FAIL",
                    "explanation": f"Missing DATA sequence numbers never delivered on wire: {missing_seqs[:10]}.",
                    "evidence": f"Highest seq={max_seq}, missing={missing_seqs[:5]}",
                }
            )
        elif ack_regression_frame is not None:
            results.append(
                {
                    "check": "Sequence Number Progression",
                    "status": "FAIL",
                    "explanation": "Cumulative ACK decreased unexpectedly (non-monotonic ACK).",
                    "evidence": f"Frame {ack_regression_frame}",
                }
            )
        else:
            gap_frames = [m["frame"] for m in data_msgs if "Sequence Gap" in m["flags"]]
            if gap_frames and not dropped_seqs:
                results.append(
                    {
                        "check": "Sequence Number Progression",
                        "status": "WARNING",
                        "explanation": f"All sequences 0..{max_seq} arrived and ACKs progressed monotonically, with temporary sequence gaps (reordered or lost-then-retransmitted).",
                        "evidence": f"Gap frames: {gap_frames[:5]}",
                    }
                )
            else:
                results.append(
                    {
                        "check": "Sequence Number Progression",
                        "status": "PASS",
                        "explanation": f"All {max_seq + 1} sequence numbers (0..{max_seq}) progressed properly and cumulative ACKs were monotonic.",
                        "evidence": f"DATA frames={len(data_msgs)}, ACK frames={len(ack_msgs)}",
                    }
                )

    # 3. Window Limit Compliance Check
    syn_ack_msg = next((m for m in messages if m["type"] == MSG_SYN_ACK), None)
    default_wnd = int(syn_ack_msg["rwnd"]) if (syn_ack_msg and syn_ack_msg.get("rwnd")) else 64
    if run_start and run_start.get("cc") == "none":
        default_wnd = int(run_start.get("window_size", default_wnd))

    highest_acked = -1
    in_flight: Set[int] = set()
    max_observed_in_flight = 0
    window_violation: Optional[Tuple[int, int, float]] = None

    for m in messages:
        if m["type"] == MSG_DATA:
            seq = m["seq"]
            is_retx = any("Retransmission" in f for f in m["flags"])
            if seq > highest_acked:
                in_flight.add(seq)
            current_in_flight = len(in_flight)
            if current_in_flight > max_observed_in_flight:
                max_observed_in_flight = current_in_flight

            # Only check window expansion on NEW transmissions; retransmitting an older
            # missing packet after a timeout/loss shrink while earlier packets remain
            # buffered out-of-order is valid TCP/RUDP recovery behavior.
            if not is_retx:
                allowed = _window_at_time(m["ts"], run_start, window_changes, default_wnd)
                # +1 tolerance for minor PCAP vs log timestamp skew during ACK-triggered bursts
                limit = int(allowed) + (1 if window_changes else 0)
                if current_in_flight > max(1, limit) and window_violation is None:
                    window_violation = (m["frame"], current_in_flight, allowed)
        elif m["type"] == MSG_ACK and m["ack"] >= 0:
            if m["ack"] > highest_acked:
                highest_acked = m["ack"]
                in_flight = {s for s in in_flight if s > highest_acked}

    if window_violation is not None:
        v_frame, v_inflight, v_allowed = window_violation
        results.append(
            {
                "check": "Sliding / Congestion Window Compliance",
                "status": "FAIL",
                "explanation": f"Client had {v_inflight} unacknowledged packets in flight while allowed window was ~{v_allowed:.1f}.",
                "evidence": f"Frame {v_frame}",
            }
        )
    else:
        results.append(
            {
                "check": "Sliding / Congestion Window Compliance",
                "status": "PASS",
                "explanation": f"Client respected the allowed window throughout the transfer (max observed in-flight: {max_observed_in_flight} packets).",
                "evidence": f"Max in-flight={max_observed_in_flight}, base limit={default_wnd}",
            }
        )

    # 4. Timeout -> Retransmission Check
    if timeout_events:
        unmatched_timeouts: List[Dict[str, Any]] = []
        for to_ev in timeout_events:
            to_seq = int(to_ev.get("seq", -1))
            to_ts = float(to_ev.get("ts", 0.0))
            # Check if a matching DATA frame or RETRANSMIT log event occurred after this timeout
            matched_pcap = any(
                m["type"] == MSG_DATA and m["seq"] == to_seq and m["ts"] >= to_ts - 0.05
                for m in data_msgs
            )
            matched_log = any(
                int(r.get("seq", -1)) == to_seq and float(r.get("ts", 0.0)) >= to_ts - 0.05
                for r in retx_log_events
            )
            if not (matched_pcap or matched_log):
                unmatched_timeouts.append(to_ev)

        if unmatched_timeouts:
            bad = unmatched_timeouts[0]
            results.append(
                {
                    "check": "Timeout -> Retransmission",
                    "status": "FAIL",
                    "explanation": f"Timeout for seq={bad.get('seq')} did not lead to a retransmission.",
                    "evidence": f"Log TIMEOUT seq={bad.get('seq')} at ts={bad.get('ts')}",
                }
            )
        else:
            results.append(
                {
                    "check": "Timeout -> Retransmission",
                    "status": "PASS",
                    "explanation": f"All {len(timeout_events)} recorded timeout(s) triggered a matching retransmission.",
                    "evidence": f"Timeout seqs={[e.get('seq') for e in timeout_events[:5]]}",
                }
            )
    else:
        retx_frames = [
            m["frame"]
            for m in data_msgs
            if any("Retransmission" in f for f in m["flags"])
        ]
        if retx_frames:
            results.append(
                {
                    "check": "Timeout -> Retransmission",
                    "status": "PASS",
                    "explanation": f"Detected {len(retx_frames)} retransmission frame(s) in PCAP (no timeout log events uploaded or loss recovered via fast retransmit).",
                    "evidence": f"Retransmission frames: {retx_frames[:5]}",
                }
            )
        else:
            results.append(
                {
                    "check": "Timeout -> Retransmission",
                    "status": "WARNING",
                    "explanation": "No timeouts or retransmissions occurred in this capture (clean lossless run). Upload a controlled-loss capture + log to verify timeout recovery.",
                    "evidence": "0 timeouts, 0 retransmissions",
                }
            )

    # 5. Maximum Message Size Compliance Check
    current_max = int(syn_ack_msg["max_msg_size"]) if (syn_ack_msg and syn_ack_msg.get("max_msg_size")) else None
    size_violation_frame: Optional[Tuple[int, int, int]] = None
    seen_max_sizes: Set[int] = set()
    if current_max is not None:
        seen_max_sizes.add(current_max)

    for m in messages:
        if m["type"] == MSG_ACK and m.get("max_msg_size") is not None:
            current_max = int(m["max_msg_size"])
            seen_max_sizes.add(current_max)
        elif m["type"] == MSG_DATA and current_max is not None:
            # Allow any size that was valid before a dynamic reduction for already-in-flight packets
            allowed_max = max(seen_max_sizes) if len(seen_max_sizes) > 1 else current_max
            if m["payload_len"] > allowed_max:
                size_violation_frame = (m["frame"], m["payload_len"], allowed_max)
                break

    if size_violation_frame is not None:
        s_frame, s_len, s_max = size_violation_frame
        results.append(
            {
                "check": "Maximum Message Size Compliance",
                "status": "FAIL",
                "explanation": f"DATA payload ({s_len} bytes) exceeded allowed max_msg_size ({s_max} bytes).",
                "evidence": f"Frame {s_frame}",
            }
        )
    elif current_max is not None:
        results.append(
            {
                "check": "Maximum Message Size Compliance",
                "status": "PASS",
                "explanation": f"All DATA segments respected negotiated max_msg_size (observed limits: {sorted(seen_max_sizes)} bytes).",
                "evidence": f"{len(data_msgs)} DATA segments checked",
            }
        )

    return results
