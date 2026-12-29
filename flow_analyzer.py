"""Pure Scapy flow grouping, client/server inference, and 30-packet feature extraction."""

from __future__ import annotations

from collections import defaultdict
import io
import json
import statistics
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Set, Tuple

import pandas as pd
import scapy.all as scapy

MAX_PACKETS: int = 30
KNOWN_SERVER_PORTS: FrozenSet[int] = frozenset(
    {5554, 5555, 80, 443, 8080, 8000, 5000, 22, 53}
)

DIRECTION_CLIENT_TO_SERVER: int = 1
DIRECTION_SERVER_TO_CLIENT: int = -1
DIRECTION_PADDING: int = 0

Endpoint = Tuple[str, int]
FlowKey = Tuple[str, Endpoint, Endpoint, bool]
OrderedPacketItem = Tuple[int, Any, Endpoint, Endpoint]

_EX2_NUMERIC_FIELDS: Tuple[str, ...] = (
    "calc_requests",
    "gpt_requests",
    "error_responses",
    "duplicate_requests",
    "proxy_cache_hits",
    "proxy_cache_misses",
    "proxy_cache_bypasses",
    "server_from_cache_hits",
)

FEATURE_CATALOG: List[Dict[str, Any]] = [
    {
        "key": "direction_switches",
        "label": "Direction Switches",
        "category": "Metadata (Encrypted-Safe)",
        "encrypted_safe": True,
        "what_it_describes": (
            "Counts how many times consecutive packets flip between Client->Server "
            "and Server->Client across the full flow."
        ),
        "why_useful": (
            "Distinguishes interactive request-response protocols (high switch count) "
            "from unidirectional bulk transfers even when payloads are encrypted."
        ),
    },
    {
        "key": "burst_lengths",
        "label": "Burst Lengths",
        "category": "Metadata (Encrypted-Safe)",
        "encrypted_safe": True,
        "what_it_describes": (
            "Measures the maximum consecutive packet run from client, maximum run "
            "from server, and mean burst length across all directional runs."
        ),
        "why_useful": (
            "Reveals streaming, pipelining, or multi-packet responses versus strict "
            "single-packet turn-taking without inspecting application bytes."
        ),
    },
    {
        "key": "byte_ratios",
        "label": "Byte Ratios",
        "category": "Metadata (Encrypted-Safe)",
        "encrypted_safe": True,
        "what_it_describes": (
            "Captures the share of total flow bytes sent by the client (C2S ratio) "
            "and the directional asymmetry ratio (C2S / S2C bytes)."
        ),
        "why_useful": (
            "Identifies upload-heavy vs. download-heavy or symmetric RPC sessions "
            "purely from packet lengths and directions."
        ),
    },
    {
        "key": "iat_stats",
        "label": "Inter-Arrival Time (IAT) Stats",
        "category": "Metadata (Encrypted-Safe)",
        "encrypted_safe": True,
        "what_it_describes": (
            "Summarizes the mean, population standard deviation, and maximum "
            "inter-packet arrival gap (ms) over all real packets in the flow."
        ),
        "why_useful": (
            "Separates automated back-to-back bursts (sub-ms IAT) from human think "
            "time or upstream API latency spikes."
        ),
    },
    {
        "key": "payload_packet_ratio",
        "label": "Payload Packet Ratio",
        "category": "Metadata (Encrypted-Safe)",
        "encrypted_safe": True,
        "what_it_describes": (
            "Fraction of packets carrying non-empty L4 (TCP/UDP) payload bytes "
            "alongside total L4 payload volume, excluding Ethernet padding."
        ),
        "why_useful": (
            "Quantifies control/ACK/handshake overhead relative to actual data "
            "delivery in the transport session."
        ),
    },
    {
        "key": "ex2_workload_counts",
        "label": "EX2 Workload Counts",
        "category": "EX2 Application-Layer",
        "encrypted_safe": False,
        "what_it_describes": (
            "Counts decoded EX2 newline-delimited JSON calc requests, gpt requests, "
            "and error responses (ok=false)."
        ),
        "why_useful": (
            "Provides direct visibility into plaintext EX2 workload mix and error "
            "rates when traffic is unencrypted."
        ),
    },
    {
        "key": "duplicate_requests",
        "label": "Duplicate Requests",
        "category": "EX2 Application-Layer",
        "encrypted_safe": False,
        "what_it_describes": (
            "Counts repeated EX2 requests matching the canonical (mode, data) cache "
            "key within the same flow."
        ),
        "why_useful": (
            "Quantifies cacheable repetition in client workloads and explains why "
            "cache hit opportunities arise."
        ),
    },
    {
        "key": "cache_breakdown",
        "label": "Cache Hit / Miss / Bypass Breakdown",
        "category": "EX2 Application-Layer",
        "encrypted_safe": False,
        "what_it_describes": (
            "Tracks proxy_cache outcomes (hit, miss, bypass) and server-side "
            "meta.from_cache hits across decoded EX2 responses."
        ),
        "why_useful": (
            "Verifies proxy vs. server caching behavior, cache bypass flags, and "
            "upstream offloading directly from captured frames."
        ),
    },
]


def parse_pcap_bytes(raw_bytes: bytes) -> List[Any]:
    """Parse raw PCAP or PCAPNG bytes into a list of Scapy packets."""
    if not raw_bytes:
        return []
    return list(scapy.rdpcap(io.BytesIO(raw_bytes)))


def identify_flow_key(
    packet: Any,
) -> Tuple[str, Endpoint, Endpoint, bool, Endpoint, Endpoint]:
    """Extract canonical bidirectional flow endpoints and packet endpoints.

    Inspects IP/IPv6 and TCP/UDP/ICMP layers directly so captures without an
    Ethernet header (e.g., Windows Loopback link_type=0) are handled cleanly.

    Returns:
        (proto, canon_ep_a, canon_ep_b, has_ports, pkt_src_ep, pkt_dst_ep)
    """
    if packet.haslayer(scapy.IP):
        ip_layer = packet[scapy.IP]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ip_proto = int(ip_layer.proto)
    elif packet.haslayer(scapy.IPv6):
        ip_layer = packet[scapy.IPv6]
        src_ip = str(ip_layer.src)
        dst_ip = str(ip_layer.dst)
        ip_proto = int(ip_layer.nh)
    else:
        proto = "ARP" if packet.haslayer(scapy.ARP) else "NON-IP"
        na_ep: Endpoint = ("N/A", 0)
        return proto, na_ep, na_ep, False, na_ep, na_ep

    if packet.haslayer(scapy.TCP):
        tcp_layer = packet[scapy.TCP]
        pkt_src_ep = (src_ip, int(tcp_layer.sport))
        pkt_dst_ep = (dst_ip, int(tcp_layer.dport))
        proto = "TCP"
        has_ports = True
    elif packet.haslayer(scapy.UDP):
        udp_layer = packet[scapy.UDP]
        pkt_src_ep = (src_ip, int(udp_layer.sport))
        pkt_dst_ep = (dst_ip, int(udp_layer.dport))
        proto = "UDP"
        has_ports = True
    else:
        pkt_src_ep = (src_ip, 0)
        pkt_dst_ep = (dst_ip, 0)
        proto = "ICMP" if (packet.haslayer(scapy.ICMP) or ip_proto == 1) else f"IP-{ip_proto}"
        has_ports = False

    canon_ep_a = min(pkt_src_ep, pkt_dst_ep)
    canon_ep_b = max(pkt_src_ep, pkt_dst_ep)
    return proto, canon_ep_a, canon_ep_b, has_ports, pkt_src_ep, pkt_dst_ep


def detect_client_server(
    ordered_items: Sequence[OrderedPacketItem],
    proto: str,
    has_ports: bool,
) -> Tuple[Endpoint, Endpoint, str]:
    """Infer which endpoint is Client and which is Server using a 4-tier priority.

    Priority:
        1. First TCP packet with SYN set and ACK unset -> sender is Client.
        2. Exactly one endpoint port in KNOWN_SERVER_PORTS -> that endpoint is Server.
        3. Ports differ -> lower port is Server.
        4. Fallback -> first packet sender is Client.
    """
    if not ordered_items:
        raise ValueError("ordered_items must not be empty")

    if proto == "TCP":
        for _, pkt, src_ep, dst_ep in ordered_items:
            if pkt.haslayer(scapy.TCP):
                flags = int(pkt[scapy.TCP].flags)
                if (flags & 0x02) and not (flags & 0x10):
                    return src_ep, dst_ep, "TCP SYN handshake"

    _, _, first_src_ep, first_dst_ep = ordered_items[0]

    if has_ports:
        src_known = first_src_ep[1] in KNOWN_SERVER_PORTS
        dst_known = first_dst_ep[1] in KNOWN_SERVER_PORTS
        if src_known != dst_known:
            if src_known:
                return first_dst_ep, first_src_ep, "Known server port"
            return first_src_ep, first_dst_ep, "Known server port"

        if first_src_ep[1] != first_dst_ep[1]:
            if first_src_ep[1] < first_dst_ep[1]:
                return first_dst_ep, first_src_ep, "Lower port heuristic"
            return first_src_ep, first_dst_ep, "Lower port heuristic"

    return first_src_ep, first_dst_ep, "First packet sender"


def _group_and_order_packets(
    packets: Sequence[Any],
) -> List[Tuple[FlowKey, List[OrderedPacketItem]]]:
    """Group packets into canonical bidirectional flows and order packets/flows chronologically."""
    grouped: Dict[FlowKey, List[OrderedPacketItem]] = defaultdict(list)

    for frame_num, pkt in enumerate(packets, start=1):
        proto, ep_a, ep_b, has_ports, src_ep, dst_ep = identify_flow_key(pkt)
        flow_key: FlowKey = (proto, ep_a, ep_b, has_ports)
        grouped[flow_key].append((frame_num, pkt, src_ep, dst_ep))

    ordered_groups: List[Tuple[FlowKey, List[OrderedPacketItem]]] = []
    for flow_key, items in grouped.items():
        items.sort(key=lambda item: (float(item[1].time), item[0]))
        ordered_groups.append((flow_key, items))

    ordered_groups.sort(
        key=lambda entry: (float(entry[1][0][1].time), entry[1][0][0])
    )
    return ordered_groups


def _compute_30_packet_vectors(
    ordered_items: Sequence[OrderedPacketItem],
    client_ep: Endpoint,
) -> Tuple[List[int], List[int], List[float]]:
    """Compute fixed-length 30-packet vectors for sizes, directions, and IATs (ms)."""
    window = ordered_items[:MAX_PACKETS]
    sizes: List[int] = [0] * MAX_PACKETS
    directions: List[int] = [DIRECTION_PADDING] * MAX_PACKETS
    iats_ms: List[float] = [0.0] * MAX_PACKETS

    prev_time: float | None = None
    for idx, (_, pkt, src_ep, _) in enumerate(window):
        pkt_time = float(pkt.time)
        sizes[idx] = len(pkt)
        directions[idx] = (
            DIRECTION_CLIENT_TO_SERVER
            if src_ep == client_ep
            else DIRECTION_SERVER_TO_CLIENT
        )
        if idx > 0 and prev_time is not None:
            iats_ms[idx] = max(0.0, (pkt_time - prev_time) * 1000.0)
        prev_time = pkt_time

    return sizes, directions, iats_ms


def _format_display_label(
    flow_id: str,
    proto: str,
    has_ports: bool,
    client_ip: str,
    client_port: int,
    server_ip: str,
    server_port: int,
    packet_count: int,
) -> str:
    """Create a human-readable summary label for a flow."""
    if has_ports:
        return (
            f"{flow_id} | {proto} {client_ip}:{client_port} -> "
            f"{server_ip}:{server_port} ({packet_count} pkts)"
        )
    if proto not in ("ARP", "NON-IP"):
        return f"{flow_id} | {proto} {client_ip} -> {server_ip} ({packet_count} pkts)"
    return f"{flow_id} | {proto} ({packet_count} pkts)"


def _extract_l4_payload(packet: Any) -> bytes:
    """Return L4 (TCP/UDP) payload bytes, excluding any trailing Scapy Padding layer."""
    if packet.haslayer(scapy.TCP):
        l4_payload = packet[scapy.TCP].payload
    elif packet.haslayer(scapy.UDP):
        l4_payload = packet[scapy.UDP].payload
    else:
        return b""

    if not l4_payload or isinstance(l4_payload, (scapy.NoPayload, scapy.Padding)):
        return b""

    if l4_payload.haslayer(scapy.Padding):
        trimmed = l4_payload.copy()
        cur = trimmed
        while cur.payload and not isinstance(cur.payload, scapy.NoPayload):
            if isinstance(cur.payload, scapy.Padding):
                cur.remove_payload()
                break
            cur = cur.payload
        return bytes(trimmed)

    return bytes(l4_payload)


def _compute_metadata_features(
    ordered_items: Sequence[OrderedPacketItem],
    l4_payloads: Sequence[bytes],
    client_ep: Endpoint,
    c2s_bytes: int,
    s2c_bytes: int,
) -> Dict[str, Any]:
    """Compute encrypted-safe metadata features over all real packets in a flow."""
    n = len(ordered_items)
    total_bytes = c2s_bytes + s2c_bytes

    runs: List[Tuple[int, int]] = []
    times: List[float] = []
    payload_packets = 0
    payload_bytes_total = 0

    for (_, pkt, src_ep, _), payload in zip(ordered_items, l4_payloads):
        direction = (
            DIRECTION_CLIENT_TO_SERVER
            if src_ep == client_ep
            else DIRECTION_SERVER_TO_CLIENT
        )
        if runs and runs[-1][0] == direction:
            runs[-1] = (direction, runs[-1][1] + 1)
        else:
            runs.append((direction, 1))

        times.append(float(pkt.time))
        if payload:
            payload_packets += 1
            payload_bytes_total += len(payload)

    direction_switches = max(0, len(runs) - 1)
    client_runs = [length for d, length in runs if d == DIRECTION_CLIENT_TO_SERVER]
    server_runs = [length for d, length in runs if d == DIRECTION_SERVER_TO_CLIENT]
    max_client_burst = max(client_runs) if client_runs else 0
    max_server_burst = max(server_runs) if server_runs else 0
    mean_burst_packets = (n / len(runs)) if runs else 0.0

    c2s_byte_ratio = (c2s_bytes / total_bytes) if total_bytes > 0 else 0.0
    c2s_to_s2c_byte_ratio: Optional[float] = (
        (c2s_bytes / s2c_bytes) if s2c_bytes > 0 else None
    )

    iats_ms = [max(0.0, (times[i] - times[i - 1]) * 1000.0) for i in range(1, n)]
    if iats_ms:
        iat_mean_ms = statistics.fmean(iats_ms)
        iat_std_ms = statistics.pstdev(iats_ms)
        iat_max_ms = max(iats_ms)
    else:
        iat_mean_ms = 0.0
        iat_std_ms = 0.0
        iat_max_ms = 0.0

    payload_packet_ratio = (payload_packets / n) if n > 0 else 0.0

    return {
        "direction_switches": direction_switches,
        "max_client_burst": max_client_burst,
        "max_server_burst": max_server_burst,
        "mean_burst_packets": mean_burst_packets,
        "c2s_byte_ratio": c2s_byte_ratio,
        "c2s_to_s2c_byte_ratio": c2s_to_s2c_byte_ratio,
        "iat_mean_ms": iat_mean_ms,
        "iat_std_ms": iat_std_ms,
        "iat_max_ms": iat_max_ms,
        "payload_packet_ratio": payload_packet_ratio,
        "payload_bytes_total": payload_bytes_total,
    }


def _summarize_ex2_request(mode: str, data: Dict[str, Any]) -> str:
    """Create a short human-readable summary for a decoded EX2 request."""
    if mode == "calc" and "expr" in data:
        text = str(data["expr"])
    elif mode == "gpt" and "prompt" in data:
        text = str(data["prompt"])
    else:
        text = json.dumps(data, ensure_ascii=False)
    if len(text) > 60:
        text = text[:57] + "..."
    return f"{mode}: {text}"


def _summarize_ex2_response(obj: Dict[str, Any], ok: bool) -> str:
    """Create a short human-readable summary for a decoded EX2 response."""
    if ok:
        text = repr(obj.get("result"))
        if len(text) > 60:
            text = text[:57] + "..."
        return f"ok result={text}"
    code = str(obj.get("code", "ERROR"))
    err = str(obj.get("error", ""))
    if len(err) > 50:
        err = err[:47] + "..."
    return f"error {code}: {err}"


def _classify_ex2_message(
    obj: Dict[str, Any],
    direction: str,
    frame_num: int,
    seen_request_keys: Set[str],
    counts: Dict[str, int],
) -> Optional[Dict[str, Any]]:
    """Validate an EX2 request/response JSON object, update counters, and format record."""
    if isinstance(obj.get("mode"), str) and isinstance(obj.get("data"), dict):
        mode = obj["mode"]
        data = obj["data"]
        if mode == "calc":
            counts["calc_requests"] += 1
        elif mode == "gpt":
            counts["gpt_requests"] += 1

        cache_key = json.dumps(
            {"mode": mode, "data": data},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )
        if cache_key in seen_request_keys:
            counts["duplicate_requests"] += 1
        else:
            seen_request_keys.add(cache_key)

        return {
            "direction": direction,
            "kind": "request",
            "mode": mode,
            "ok": None,
            "proxy_cache": None,
            "from_cache": None,
            "frame": frame_num,
            "summary": _summarize_ex2_request(mode, data),
        }

    if isinstance(obj.get("ok"), bool):
        ok = obj["ok"]
        if not ok:
            counts["error_responses"] += 1

        meta = obj.get("meta")
        proxy_cache: Optional[str] = None
        from_cache: Optional[bool] = None
        if isinstance(meta, dict):
            raw_proxy_cache = meta.get("proxy_cache")
            if isinstance(raw_proxy_cache, str):
                proxy_cache = raw_proxy_cache
                if proxy_cache == "hit":
                    counts["proxy_cache_hits"] += 1
                elif proxy_cache == "miss":
                    counts["proxy_cache_misses"] += 1
                elif proxy_cache == "bypass":
                    counts["proxy_cache_bypasses"] += 1

            raw_from_cache = meta.get("from_cache")
            if isinstance(raw_from_cache, bool):
                from_cache = raw_from_cache
                if from_cache is True:
                    counts["server_from_cache_hits"] += 1

        return {
            "direction": direction,
            "kind": "response",
            "mode": None,
            "ok": ok,
            "proxy_cache": proxy_cache,
            "from_cache": from_cache,
            "frame": frame_num,
            "summary": _summarize_ex2_response(obj, ok),
        }

    return None


def _extract_ex2_features(
    ordered_items: Sequence[OrderedPacketItem],
    l4_payloads: Sequence[bytes],
    proto: str,
    client_ep: Endpoint,
) -> Dict[str, Any]:
    """Parse per-direction TCP newline-delimited UTF-8 EX2 JSON messages."""
    empty_result: Dict[str, Any] = {
        "ex2_detected": False,
        "ex2_messages": [],
        **{field: None for field in _EX2_NUMERIC_FIELDS},
    }
    if proto != "TCP":
        return empty_result

    buffers: Dict[str, bytearray] = {"C->S": bytearray(), "S->C": bytearray()}
    counts: Dict[str, int] = {field: 0 for field in _EX2_NUMERIC_FIELDS}
    seen_request_keys: Set[str] = set()
    ex2_messages: List[Dict[str, Any]] = []

    for (frame_num, _, src_ep, _), payload in zip(ordered_items, l4_payloads):
        if not payload:
            continue
        direction = "C->S" if src_ep == client_ep else "S->C"
        buf = buffers[direction]
        buf.extend(payload)

        while b"\n" in buf:
            nl_idx = buf.index(b"\n")
            line_bytes = bytes(buf[:nl_idx])
            del buf[: nl_idx + 1]

            try:
                line_text = line_bytes.decode("utf-8")
                obj = json.loads(line_text)
            except (UnicodeDecodeError, json.JSONDecodeError):
                continue

            if not isinstance(obj, dict):
                continue

            entry = _classify_ex2_message(
                obj=obj,
                direction=direction,
                frame_num=frame_num,
                seen_request_keys=seen_request_keys,
                counts=counts,
            )
            if entry is not None:
                ex2_messages.append(entry)

    if not ex2_messages:
        return empty_result

    return {
        "ex2_detected": True,
        "ex2_messages": ex2_messages,
        **counts,
    }


def _build_flow_record(
    flow_index: int,
    flow_key: FlowKey,
    ordered_items: List[OrderedPacketItem],
) -> Dict[str, Any]:
    """Assemble the complete feature dictionary for a single ordered flow."""
    proto, _, _, has_ports = flow_key
    client_ep, server_ep, detection_method = detect_client_server(
        ordered_items, proto, has_ports
    )
    client_ip, client_port = client_ep
    server_ip, server_port = server_ep

    flow_id = f"Flow {flow_index}"
    start_time = float(ordered_items[0][1].time)
    end_time = float(ordered_items[-1][1].time)
    flow_duration_s = max(0.0, end_time - start_time)

    actual_packet_count = len(ordered_items)
    analyzed_window_packets = min(actual_packet_count, MAX_PACKETS)
    padded_slots = max(0, MAX_PACKETS - actual_packet_count)

    c2s_packets = 0
    s2c_packets = 0
    c2s_bytes = 0
    s2c_bytes = 0
    frame_numbers: List[int] = []
    l4_payloads: List[bytes] = []

    for frame_num, pkt, src_ep, _ in ordered_items:
        pkt_len = len(pkt)
        frame_numbers.append(frame_num)
        l4_payloads.append(_extract_l4_payload(pkt))
        if src_ep == client_ep:
            c2s_packets += 1
            c2s_bytes += pkt_len
        else:
            s2c_packets += 1
            s2c_bytes += pkt_len

    packet_sizes_30, packet_directions_30, packet_iats_ms_30 = (
        _compute_30_packet_vectors(ordered_items, client_ep)
    )
    metadata_features = _compute_metadata_features(
        ordered_items=ordered_items,
        l4_payloads=l4_payloads,
        client_ep=client_ep,
        c2s_bytes=c2s_bytes,
        s2c_bytes=s2c_bytes,
    )
    ex2_features = _extract_ex2_features(
        ordered_items=ordered_items,
        l4_payloads=l4_payloads,
        proto=proto,
        client_ep=client_ep,
    )

    display_label = _format_display_label(
        flow_id=flow_id,
        proto=proto,
        has_ports=has_ports,
        client_ip=client_ip,
        client_port=client_port,
        server_ip=server_ip,
        server_port=server_port,
        packet_count=actual_packet_count,
    )

    return {
        "flow_id": flow_id,
        "display_label": display_label,
        "protocol": proto,
        "has_ports": has_ports,
        "client_ip": client_ip,
        "client_port": client_port,
        "server_ip": server_ip,
        "server_port": server_port,
        "detection_method": detection_method,
        "start_time": start_time,
        "end_time": end_time,
        "flow_duration_s": flow_duration_s,
        "actual_packet_count": actual_packet_count,
        "analyzed_window_packets": analyzed_window_packets,
        "padded_slots": padded_slots,
        "c2s_packets": c2s_packets,
        "s2c_packets": s2c_packets,
        "c2s_bytes": c2s_bytes,
        "s2c_bytes": s2c_bytes,
        "total_bytes": c2s_bytes + s2c_bytes,
        "packet_sizes_30": packet_sizes_30,
        "packet_directions_30": packet_directions_30,
        "packet_iats_ms_30": packet_iats_ms_30,
        "frame_numbers": frame_numbers,
        **metadata_features,
        **ex2_features,
    }


def _format_catalog_observation(key: str, flow: Dict[str, Any]) -> Tuple[str, str]:
    """Return (value_display, observed_evidence) for a FEATURE_CATALOG key on a flow."""
    if key == "direction_switches":
        switches = flow["direction_switches"]
        return (
            f"{switches} switches",
            f"Observed {switches} direction flips across {flow['actual_packet_count']} "
            f"packets ({flow['c2s_packets']} C->S, {flow['s2c_packets']} S->C).",
        )

    if key == "burst_lengths":
        return (
            f"C={flow['max_client_burst']} / S={flow['max_server_burst']} "
            f"(mean {flow['mean_burst_packets']:.2f} pkts)",
            f"Max client burst {flow['max_client_burst']} pkts; max server burst "
            f"{flow['max_server_burst']} pkts; mean run {flow['mean_burst_packets']:.2f} pkts.",
        )

    if key == "byte_ratios":
        ratio = flow["c2s_to_s2c_byte_ratio"]
        ratio_str = f"{ratio:.2f}x" if ratio is not None else "N/A (no S->C bytes)"
        return (
            f"C2S={flow['c2s_byte_ratio']:.2%}, C2S/S2C={ratio_str}",
            f"{flow['c2s_bytes']} C->S bytes vs. {flow['s2c_bytes']} S->C bytes "
            f"({flow['total_bytes']} total bytes).",
        )

    if key == "iat_stats":
        intervals = max(0, flow["actual_packet_count"] - 1)
        evidence = (
            f"Computed across {intervals} inter-packet intervals over "
            f"{flow['flow_duration_s']:.3f} s flow duration."
            if intervals > 0
            else "Single-packet flow (0 inter-packet intervals)."
        )
        return (
            f"mean={flow['iat_mean_ms']:.2f} ms, std={flow['iat_std_ms']:.2f} ms, "
            f"max={flow['iat_max_ms']:.2f} ms",
            evidence,
        )

    if key == "payload_packet_ratio":
        return (
            f"{flow['payload_packet_ratio']:.2%} ({flow['payload_bytes_total']} B)",
            f"{flow['payload_bytes_total']} L4 payload bytes carried across "
            f"{flow['actual_packet_count']} packets.",
        )

    ex2_detected = bool(flow.get("ex2_detected"))
    if key == "ex2_workload_counts":
        if not ex2_detected:
            return (
                "N/A (not EX2)",
                "No EX2 newline-delimited JSON messages decoded (encrypted or non-EX2 flow).",
            )
        return (
            f"calc={flow['calc_requests']}, gpt={flow['gpt_requests']}, "
            f"errors={flow['error_responses']}",
            f"Decoded {len(flow['ex2_messages'])} EX2 messages: "
            f"{flow['calc_requests']} calc, {flow['gpt_requests']} gpt, "
            f"{flow['error_responses']} error responses.",
        )

    if key == "duplicate_requests":
        if not ex2_detected:
            return (
                "N/A (not EX2)",
                "Duplicate request tracking applies only when EX2 JSON requests are decoded.",
            )
        return (
            f"{flow['duplicate_requests']} duplicates",
            f"Detected {flow['duplicate_requests']} repeated (mode, data) request keys.",
        )

    if key == "cache_breakdown":
        if not ex2_detected:
            return (
                "N/A (not EX2)",
                "Cache metadata breakdown applies only when EX2 JSON responses are decoded.",
            )
        return (
            f"proxy hit={flow['proxy_cache_hits']}, miss={flow['proxy_cache_misses']}, "
            f"bypass={flow['proxy_cache_bypasses']}; server_cache={flow['server_from_cache_hits']}",
            f"Proxy hits={flow['proxy_cache_hits']}, misses={flow['proxy_cache_misses']}, "
            f"bypasses={flow['proxy_cache_bypasses']}; server from_cache hits="
            f"{flow['server_from_cache_hits']}.",
        )

    return ("N/A", "No observation formatter defined for feature key.")


def build_feature_justification_rows(flow: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Build catalog-backed feature justification and observation rows for one flow."""
    rows: List[Dict[str, Any]] = []
    for entry in FEATURE_CATALOG:
        value_display, observed_evidence = _format_catalog_observation(
            entry["key"], flow
        )
        rows.append(
            {
                "key": entry["key"],
                "label": entry["label"],
                "category": entry["category"],
                "encrypted_safe": entry["encrypted_safe"],
                "value_display": value_display,
                "what_it_describes": entry["what_it_describes"],
                "why_useful": entry["why_useful"],
                "observed_evidence": observed_evidence,
            }
        )
    return rows


_ALL_FLOWS_COLUMNS: Tuple[str, ...] = (
    "Flow ID",
    "Protocol",
    "Client",
    "Server",
    "Packets",
    "Duration (s)",
    "C->S Bytes",
    "S->C Bytes",
    "Direction Switches",
    "Max Client Burst",
    "Max Server Burst",
    "C2S Byte Ratio",
    "IAT Mean (ms)",
    "IAT Std (ms)",
    "IAT Max (ms)",
    "Payload Ratio",
    "EX2 Detected",
    "Calc Requests",
    "GPT Requests",
    "Duplicates",
    "Proxy Cache Hits",
    "Proxy Cache Misses",
    "Server Cache Hits",
)


def build_all_flows_dataframe(flows: Sequence[Dict[str, Any]]) -> pd.DataFrame:
    """Return a tidy DataFrame comparing all flows across metadata and EX2 features."""
    rows: List[Dict[str, Any]] = []
    for f in flows:
        client_str = (
            f"{f['client_ip']}:{f['client_port']}"
            if f.get("has_ports")
            else f["client_ip"]
        )
        server_str = (
            f"{f['server_ip']}:{f['server_port']}"
            if f.get("has_ports")
            else f["server_ip"]
        )
        rows.append(
            {
                "Flow ID": f["flow_id"],
                "Protocol": f["protocol"],
                "Client": client_str,
                "Server": server_str,
                "Packets": f["actual_packet_count"],
                "Duration (s)": f["flow_duration_s"],
                "C->S Bytes": f["c2s_bytes"],
                "S->C Bytes": f["s2c_bytes"],
                "Direction Switches": f["direction_switches"],
                "Max Client Burst": f["max_client_burst"],
                "Max Server Burst": f["max_server_burst"],
                "C2S Byte Ratio": f["c2s_byte_ratio"],
                "IAT Mean (ms)": f["iat_mean_ms"],
                "IAT Std (ms)": f["iat_std_ms"],
                "IAT Max (ms)": f["iat_max_ms"],
                "Payload Ratio": f["payload_packet_ratio"],
                "EX2 Detected": f["ex2_detected"],
                "Calc Requests": f["calc_requests"],
                "GPT Requests": f["gpt_requests"],
                "Duplicates": f["duplicate_requests"],
                "Proxy Cache Hits": f["proxy_cache_hits"],
                "Proxy Cache Misses": f["proxy_cache_misses"],
                "Server Cache Hits": f["server_from_cache_hits"],
            }
        )
    return pd.DataFrame(rows, columns=_ALL_FLOWS_COLUMNS)


def analyze_flows(packets: Sequence[Any]) -> List[Dict[str, Any]]:
    """Group captured packets into flows and extract per-flow features."""
    if not packets:
        return []

    ordered_groups = _group_and_order_packets(packets)
    return [
        _build_flow_record(idx, flow_key, ordered_items)
        for idx, (flow_key, ordered_items) in enumerate(ordered_groups, start=1)
    ]
