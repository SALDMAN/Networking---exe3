"""V1 capture summary and Streamlit rendering views (preserved from Assignment 1)."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
import datetime
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

import pandas as pd
import plotly.express as px
import scapy.all as scapy
from scapy.layers.http import HTTPRequest, HTTPResponse
import streamlit as st

_PROTOCOL_LAYERS: Tuple[Tuple[str, Any], ...] = (
    ("ARP", scapy.ARP),
    ("DNS", scapy.DNS),
    ("ICMP", scapy.ICMP),
    ("TCP", scapy.TCP),
    ("UDP", scapy.UDP),
)

_REQUEST_DETAIL_FIELDS: Tuple[str, ...] = (
    "Host",
    "Method",
    "URI",
    "Source IP",
    "Destination IP",
    "Source Port",
    "Destination Port",
    "Request Frame",
)

_RESPONSE_DETAIL_FIELDS: Tuple[str, ...] = (
    "Status Code",
    "Response Time (ms)",
    "Response Frame",
)


def get_text(value: Any) -> str:
    """Convert Scapy header values (None, bytes, or scalar) to plain text."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _extract_ip_pair(packet: Any) -> Optional[Tuple[str, str]]:
    """Return (src, dst) from IP or IPv6 layer without assuming Ethernet."""
    if packet.haslayer(scapy.IP):
        return packet[scapy.IP].src, packet[scapy.IP].dst
    if packet.haslayer(scapy.IPv6):
        return packet[scapy.IPv6].src, packet[scapy.IPv6].dst
    return None


def _classify_protocol(packet: Any) -> str:
    """Classify a packet in the exact v1 order: ARP -> DNS -> ICMP -> TCP -> UDP -> Other."""
    for name, layer in _PROTOCOL_LAYERS:
        if packet.haslayer(layer):
            return name
    return "Other"


def summarize_capture(packets: Sequence[Any]) -> Dict[str, Any]:
    """Compute v1 capture metrics, traffic volume series, and paired HTTP transactions."""
    if len(packets) == 0:
        return {
            "packet_count": 0,
            "start_time": 0.0,
            "end_time": 0.0,
            "duration": 0.0,
            "ip_count": Counter(),
            "protocol_count": Counter(),
            "traffic_df": pd.DataFrame(columns=["Second", "Bytes"]),
            "transactions": [],
        }

    packet_count = len(packets)
    start_time = float(packets[0].time)
    end_time = float(packets[-1].time)
    duration = max(0.0, end_time - start_time)

    ip_count: Counter[str] = Counter()
    protocol_count: Counter[str] = Counter()
    traffic_data: Dict[int, int] = {}
    pending_requests: Dict[Tuple[str, str, int, int], Deque[Dict[str, Any]]] = defaultdict(deque)
    transactions: List[Dict[str, Any]] = []

    for frame_number, packet in enumerate(packets, start=1):
        ip_pair = _extract_ip_pair(packet)
        if ip_pair is not None:
            ip_src, ip_dst = ip_pair
            ip_count[ip_src] += 1
            ip_count[ip_dst] += 1

        protocol_count[_classify_protocol(packet)] += 1

        second = int(float(packet.time) - start_time)
        traffic_data[second] = traffic_data.get(second, 0) + len(packet)

        if ip_pair is None or not packet.haslayer(scapy.TCP):
            continue

        ip_src, ip_dst = ip_pair
        tcp_src = packet[scapy.TCP].sport
        tcp_dst = packet[scapy.TCP].dport
        current_flow = (ip_src, ip_dst, tcp_src, tcp_dst)

        if packet.haslayer(HTTPRequest):
            request = packet[HTTPRequest]
            pending_requests[current_flow].append(
                {
                    "Host": get_text(request.Host),
                    "Method": get_text(request.Method),
                    "URI": get_text(request.Path),
                    "Source IP": ip_src,
                    "Destination IP": ip_dst,
                    "Source Port": tcp_src,
                    "Destination Port": tcp_dst,
                    "Request Frame": frame_number,
                    "Request Time": float(packet.time),
                }
            )
        elif packet.haslayer(HTTPResponse):
            response = packet[HTTPResponse]
            request_flow = (ip_dst, ip_src, tcp_dst, tcp_src)
            if pending_requests[request_flow]:
                request_data = pending_requests[request_flow].popleft()
                response_time = float(packet.time)
                transactions.append(
                    {
                        "Host": request_data["Host"],
                        "Method": request_data["Method"],
                        "URI": request_data["URI"],
                        "Source IP": request_data["Source IP"],
                        "Destination IP": request_data["Destination IP"],
                        "Source Port": request_data["Source Port"],
                        "Destination Port": request_data["Destination Port"],
                        "Status Code": get_text(response.Status_Code),
                        "Response Time (ms)": round(
                            (response_time - request_data["Request Time"]) * 1000, 3
                        ),
                        "Request Frame": request_data["Request Frame"],
                        "Response Frame": frame_number,
                    }
                )

    traffic_df = pd.DataFrame(sorted(traffic_data.items()), columns=["Second", "Bytes"])

    return {
        "packet_count": packet_count,
        "start_time": start_time,
        "end_time": end_time,
        "duration": duration,
        "ip_count": ip_count,
        "protocol_count": protocol_count,
        "traffic_df": traffic_df,
        "transactions": transactions,
    }


def _render_http_transactions(transactions: List[Dict[str, Any]]) -> None:
    """Render the HTTP transactions table and selected-transaction breakdown."""
    st.subheader("HTTP Transactions")
    if not transactions:
        st.info("No complete HTTP transactions were found.")
        return

    transaction_df = pd.DataFrame(transactions)
    st.dataframe(transaction_df, width="stretch", hide_index=True)

    st.subheader("Transaction Details")
    transaction_options = [
        f"Transaction {i + 1} - "
        f"{tx['Method']} "
        f"{tx['URI']} "
        f"(Frames {tx['Request Frame']}-"
        f"{tx['Response Frame']})"
        for i, tx in enumerate(transactions)
    ]
    selected_transaction = st.selectbox("Choose a transaction:", transaction_options)
    selected_index = transaction_options.index(selected_transaction)
    selected_data = transactions[selected_index]

    col1, col2 = st.columns(2)
    with col1:
        st.write("**Request Information**")
        for field in _REQUEST_DETAIL_FIELDS:
            st.write(f"{field}:", selected_data[field])
    with col2:
        st.write("**Response Information**")
        for field in _RESPONSE_DETAIL_FIELDS:
            st.write(f"{field}:", selected_data[field])


def render_v1_tab(summary: Dict[str, Any]) -> None:
    """Render all Assignment 1 capture summary sections inside Tab 1."""
    if summary["packet_count"] == 0:
        st.warning("The uploaded file contains no packets.")
        return

    st.subheader("Capture Information")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Number of total packets", summary["packet_count"])
    col2.metric(
        "Start time:",
        datetime.datetime.fromtimestamp(summary["start_time"]).strftime("%H:%M:%S"),
    )
    col3.metric(
        "End time",
        datetime.datetime.fromtimestamp(summary["end_time"]).strftime("%H:%M:%S"),
    )
    col4.metric("Duration:", round(summary["duration"], 2))

    st.subheader("IP Addresses")
    ip_data = pd.DataFrame(
        summary["ip_count"].most_common(10),
        columns=["IP Address", "Number of Appearances"],
    )
    st.dataframe(ip_data, width="stretch")

    st.subheader("Main Protocols")
    protocol_data = pd.DataFrame(
        summary["protocol_count"].most_common(),
        columns=["Protocol", "Number of Packets"],
    )
    st.dataframe(protocol_data, width="stretch")

    st.subheader("Traffic Volume Over Time")
    fig = px.line(
        summary["traffic_df"],
        x="Second",
        y="Bytes",
        title="Network Traffic Volume per Second",
        labels={
            "Second": "Time (seconds)",
            "Bytes": "Traffic Volume (bytes)",
        },
    )
    st.plotly_chart(fig, width="stretch")

    _render_http_transactions(summary["transactions"])
