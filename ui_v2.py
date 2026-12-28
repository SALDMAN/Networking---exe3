"""V2 flow grouping, 30-packet vector, and feature analysis Streamlit views."""

from __future__ import annotations

import datetime
import json
from typing import Any, Dict, List, Optional, Sequence, Tuple

import pandas as pd
import plotly.express as px
import streamlit as st

import flow_analyzer as fa

_PACKET_TABLE_COLUMNS: Tuple[str, ...] = (
    "Packet #",
    "Size (Bytes)",
    "Direction",
    "Signed Size (Bytes)",
    "IAT (ms)",
    "Status",
)

_EX2_COUNT_COLUMNS: Tuple[str, ...] = (
    "Calc Requests",
    "GPT Requests",
    "Duplicates",
    "Proxy Cache Hits",
    "Proxy Cache Misses",
    "Server Cache Hits",
)

_NUMERIC_SCATTER_FEATURES: Tuple[str, ...] = (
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
)

_DIRECTION_COLOR_MAP: Dict[str, str] = {
    "C->S (+1)": "#1f77b4",
    "S->C (-1)": "#d62728",
    "Padding (0)": "#b0b0b0",
}


def _direction_label(dir_val: int) -> str:
    """Map numeric packet direction (+1, -1, 0) to a readable label."""
    if dir_val == fa.DIRECTION_CLIENT_TO_SERVER:
        return "C->S (+1)"
    if dir_val == fa.DIRECTION_SERVER_TO_CLIENT:
        return "S->C (-1)"
    return "Padding (0)"


def _format_endpoint(ip_addr: str, port: int, has_ports: bool) -> str:
    """Format an endpoint as IP:port when ports exist, else IP."""
    return f"{ip_addr}:{port}" if has_ports else ip_addr


def _format_timestamp(ts: float) -> str:
    """Format an epoch timestamp with millisecond precision."""
    return datetime.datetime.fromtimestamp(ts).strftime("%H:%M:%S.%f")[:-3]


def _format_ex2_cell(value: Any) -> str:
    """Format mixed int/None/NaN EX2 count cells without '.0' or 'nan' artifacts."""
    if pd.isna(value):
        return "N/A"
    return str(int(value))


def build_30_packet_dataframe(flow: Dict[str, Any]) -> pd.DataFrame:
    """Build the fixed 30-row packet feature DataFrame for a single flow."""
    sizes = flow["packet_sizes_30"]
    directions = flow["packet_directions_30"]
    iats_ms = flow["packet_iats_ms_30"]
    actual_count = int(flow["actual_packet_count"])

    rows: List[Dict[str, Any]] = []
    for i in range(fa.MAX_PACKETS):
        size = int(sizes[i])
        dir_val = int(directions[i])
        iat_ms = round(float(iats_ms[i]), 3)
        is_captured = i < actual_count and dir_val != fa.DIRECTION_PADDING
        rows.append(
            {
                "Packet #": i + 1,
                "Size (Bytes)": size,
                "Direction": _direction_label(dir_val),
                "Signed Size (Bytes)": size * dir_val,
                "IAT (ms)": iat_ms,
                "Status": "Captured" if is_captured else "Zero-padded",
            }
        )

    return pd.DataFrame(rows, columns=_PACKET_TABLE_COLUMNS)


def build_justification_dataframe(flow: Dict[str, Any]) -> pd.DataFrame:
    """Convert catalog-backed feature justification rows into a display DataFrame."""
    raw_rows = fa.build_feature_justification_rows(flow)
    display_rows = [
        {
            "Feature": row["label"],
            "Category": row["category"],
            "Encrypted-Safe": "Yes" if row["encrypted_safe"] else "No (Cleartext EX2)",
            "Value": row["value_display"],
            "What It Describes": row["what_it_describes"],
            "Why Useful for Traffic Classification": row["why_useful"],
            "Observed Evidence": row["observed_evidence"],
        }
        for row in raw_rows
    ]
    return pd.DataFrame(display_rows)


def format_all_flows_display_dataframe(raw_df: pd.DataFrame) -> pd.DataFrame:
    """Create a display-formatted copy of the all-flows DataFrame without NaN/float64 artifacts."""
    display_df = raw_df.copy()
    if display_df.empty:
        return display_df

    for col in ("Duration (s)", "C2S Byte Ratio", "Payload Ratio"):
        if col in display_df.columns:
            display_df[col] = display_df[col].map(lambda v: round(float(v), 3))

    for col in ("IAT Mean (ms)", "IAT Std (ms)", "IAT Max (ms)"):
        if col in display_df.columns:
            display_df[col] = display_df[col].map(lambda v: round(float(v), 2))

    if "EX2 Detected" in display_df.columns:
        display_df["EX2 Detected"] = display_df["EX2 Detected"].map(
            lambda v: "Yes" if bool(v) else "No"
        )

    for col in _EX2_COUNT_COLUMNS:
        if col in display_df.columns:
            display_df[col] = display_df[col].map(_format_ex2_cell)

    return display_df


def _render_flow_header(flow: Dict[str, Any]) -> None:
    """Render Section 11 flow endpoint, direction detection, and timing metrics."""
    has_ports = bool(flow.get("has_ports"))
    client_label = _format_endpoint(flow["client_ip"], int(flow["client_port"]), has_ports)
    server_label = _format_endpoint(flow["server_ip"], int(flow["server_port"]), has_ports)

    row1 = st.columns(4)
    row1[0].metric("Client", client_label)
    row1[1].metric("Server", server_label)
    row1[2].metric("Protocol", flow["protocol"])
    row1[3].metric("Detection Method", flow["detection_method"])

    row2 = st.columns(4)
    row2[0].metric("Start Time", _format_timestamp(float(flow["start_time"])))
    row2[1].metric("End Time", _format_timestamp(float(flow["end_time"])))
    row2[2].metric("Duration (s)", f"{float(flow['flow_duration_s']):.3f}")
    row2[3].metric(
        "Packets (actual / 30)",
        f"{flow['actual_packet_count']} / {fa.MAX_PACKETS}",
    )


def _render_padding_policy_callout(flow: Dict[str, Any]) -> None:
    """Display the explicit 30-packet padding/truncation rule for the selected flow."""
    actual = int(flow["actual_packet_count"])
    padded = int(flow["padded_slots"])
    if actual < fa.MAX_PACKETS:
        st.info(
            f"Fixed 30-Packet Policy: this flow has {actual} captured packets, so "
            f"slots 1-{actual} hold captured values and slots {actual + 1}-{fa.MAX_PACKETS} "
            f"({padded} padded slots) are zero-padded. Direction = 0 unambiguously "
            "marks zero-padded slots (real packets always use +1 or -1)."
        )
    elif actual == fa.MAX_PACKETS:
        st.info(
            f"Fixed 30-Packet Policy: this flow has exactly {fa.MAX_PACKETS} captured "
            "packets (0 zero-padded slots). Direction = 0 is reserved exclusively for "
            "zero-padding on shorter flows."
        )
    else:
        st.info(
            f"Fixed 30-Packet Policy (Truncated Window): this flow has {actual} total "
            f"packets; the 30-packet sequence view uses the first {fa.MAX_PACKETS} packets "
            "(0 padded slots), while full-flow metadata features summarize all "
            f"{actual} packets. Direction = 0 is reserved for zero-padding."
        )


def _render_basic_30_packet_section(flow: Dict[str, Any]) -> None:
    """Render Section 12: padding policy, directional metrics, Plotly charts, and 30-row table."""
    st.subheader("Basic 30-Packet Features")
    _render_padding_policy_callout(flow)

    m_cols = st.columns(6)
    m_cols[0].metric("C->S Packets", int(flow["c2s_packets"]))
    m_cols[1].metric("S->C Packets", int(flow["s2c_packets"]))
    m_cols[2].metric("C->S Bytes", int(flow["c2s_bytes"]))
    m_cols[3].metric("S->C Bytes", int(flow["s2c_bytes"]))
    m_cols[4].metric("Total Bytes", int(flow["total_bytes"]))
    m_cols[5].metric("Flow Duration (s)", f"{float(flow['flow_duration_s']):.3f}")

    pkt_df = build_30_packet_dataframe(flow)

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        size_fig = px.bar(
            pkt_df,
            x="Packet #",
            y="Signed Size (Bytes)",
            color="Direction",
            color_discrete_map=_DIRECTION_COLOR_MAP,
            title="30-Packet Signed Size & Direction Profile",
            hover_data=["Size (Bytes)", "Status"],
        )
        size_fig.update_layout(xaxis=dict(dtick=5))
        st.plotly_chart(size_fig, width="stretch")

    with chart_col2:
        iat_fig = px.line(
            pkt_df,
            x="Packet #",
            y="IAT (ms)",
            markers=True,
            title="30-Packet Inter-Arrival Time (IAT) Profile",
            hover_data=["Direction", "Status"],
        )
        iat_fig.update_layout(xaxis=dict(dtick=5))
        st.plotly_chart(iat_fig, width="stretch")

    st.dataframe(pkt_df, width="stretch", hide_index=True)


def _render_all_flows_section(
    flows: Sequence[Dict[str, Any]],
    key_suffix: str,
) -> pd.DataFrame:
    """Render the all-flows empirical separation comparison table and scatter plot."""
    st.subheader("All-Flows Empirical Separation Comparison")
    raw_df = fa.build_all_flows_dataframe(flows)
    display_df = format_all_flows_display_dataframe(raw_df)
    st.dataframe(display_df, width="stretch", hide_index=True)

    plot_df = raw_df.copy()
    plot_df["Traffic Class"] = plot_df.apply(
        lambda row: (
            f"{row['Protocol']} (EX2)"
            if bool(row["EX2 Detected"])
            else str(row["Protocol"])
        ),
        axis=1,
    )

    ctrl_col1, ctrl_col2 = st.columns(2)
    x_default = _NUMERIC_SCATTER_FEATURES.index("Direction Switches")
    y_default = _NUMERIC_SCATTER_FEATURES.index("IAT Mean (ms)")
    with ctrl_col1:
        x_feat = st.selectbox(
            "X-Axis Feature:",
            options=_NUMERIC_SCATTER_FEATURES,
            index=x_default,
            key=f"v2_scatter_x_{key_suffix}",
        )
    with ctrl_col2:
        y_feat = st.selectbox(
            "Y-Axis Feature:",
            options=_NUMERIC_SCATTER_FEATURES,
            index=y_default,
            key=f"v2_scatter_y_{key_suffix}",
        )

    scatter_fig = px.scatter(
        plot_df,
        x=x_feat,
        y=y_feat,
        color="Traffic Class",
        hover_name="Flow ID",
        hover_data=["Client", "Server", "Packets", "EX2 Detected"],
        title=f"Flow Separation: {y_feat} vs. {x_feat}",
    )
    scatter_fig.update_traces(marker=dict(size=12))
    st.plotly_chart(scatter_fig, width="stretch")

    return raw_df


def _render_ex2_panel(flow: Dict[str, Any]) -> None:
    """Render decoded EX2 application-layer messages or an N/A banner."""
    st.subheader("EX2 Application-Layer Inspection")
    if not flow.get("ex2_detected"):
        st.info(
            "N/A (not cleartext EX2 JSON / encrypted): no newline-delimited EX2 "
            "application-layer JSON messages were decoded for this flow."
        )
        return

    summary_cols = st.columns(7)
    summary_cols[0].metric("Calc Requests", int(flow["calc_requests"]))
    summary_cols[1].metric("GPT Requests", int(flow["gpt_requests"]))
    summary_cols[2].metric("Duplicates", int(flow["duplicate_requests"]))
    summary_cols[3].metric("Proxy Cache Hits", int(flow["proxy_cache_hits"]))
    summary_cols[4].metric("Proxy Cache Misses", int(flow["proxy_cache_misses"]))
    summary_cols[5].metric("Proxy Bypasses", int(flow["proxy_cache_bypasses"]))
    summary_cols[6].metric("Server Cache Hits", int(flow["server_from_cache_hits"]))

    messages = flow.get("ex2_messages") or []
    msg_rows = [
        {
            "Frame": msg.get("frame"),
            "Direction": msg.get("direction"),
            "Kind": msg.get("kind"),
            "Mode": msg.get("mode") if msg.get("mode") is not None else "N/A",
            "OK": (
                str(msg.get("ok"))
                if msg.get("ok") is not None
                else "N/A"
            ),
            "Proxy Cache": (
                msg.get("proxy_cache")
                if msg.get("proxy_cache") is not None
                else "N/A"
            ),
            "Server From Cache": (
                str(msg.get("from_cache"))
                if msg.get("from_cache") is not None
                else "N/A"
            ),
            "Summary": msg.get("summary", ""),
        }
        for msg in messages
    ]
    st.dataframe(pd.DataFrame(msg_rows), width="stretch", hide_index=True)


def _render_exports(
    selected_flow: Dict[str, Any],
    raw_all_flows_df: pd.DataFrame,
    capture_name: str,
    key_suffix: str,
) -> None:
    """Render JSON (selected flow) and CSV (all flows) download buttons."""
    st.subheader("Exports")
    stem = capture_name.rsplit(".", 1)[0] if capture_name else "capture"
    safe_flow_id = selected_flow["flow_id"].lower().replace(" ", "_")

    flow_json = json.dumps(selected_flow, indent=2, default=str)
    all_flows_csv = raw_all_flows_df.to_csv(index=False)

    exp_col1, exp_col2 = st.columns(2)
    with exp_col1:
        st.download_button(
            label="Download Selected Flow (JSON)",
            data=flow_json,
            file_name=f"{stem}_{safe_flow_id}.json",
            mime="application/json",
            key=f"v2_export_flow_json_{key_suffix}",
        )
    with exp_col2:
        st.download_button(
            label="Download All Flows (CSV)",
            data=all_flows_csv,
            file_name=f"{stem}_all_flows.csv",
            mime="text/csv",
            key=f"v2_export_all_csv_{key_suffix}",
        )


def render_v2_tab(
    flows: Sequence[Dict[str, Any]],
    capture_name: str = "",
) -> Optional[Dict[str, Any]]:
    """Render Tab 2 (Flow & Feature Analysis V2) for Sections 11-13."""
    if not flows:
        st.info("No flows were extracted from this capture.")
        return None

    key_suffix = capture_name if capture_name else "default"

    st.subheader("Flow Filter & Selector")
    has_any_ports = any(bool(f.get("has_ports")) for f in flows)
    hide_portless = st.checkbox(
        "Hide portless background flows (ICMP / ARP / NON-IP)",
        value=has_any_ports,
        key=f"v2_hide_portless_{key_suffix}",
    )

    visible_flows = (
        [f for f in flows if f.get("has_ports")]
        if hide_portless
        else list(flows)
    )
    if not visible_flows:
        st.info(
            "All flows in this capture are portless background flows. "
            "Uncheck the filter above to inspect them."
        )
        return None

    labels = [f["display_label"] for f in visible_flows]
    selected_label = st.selectbox(
        "Select a flow to analyze:",
        options=labels,
        key=f"v2_flow_selector_{key_suffix}",
    )
    selected_flow = visible_flows[labels.index(selected_label)]

    _render_flow_header(selected_flow)
    _render_basic_30_packet_section(selected_flow)

    st.subheader("Additional Features — Explanation & Empirical Proof")
    justification_df = build_justification_dataframe(selected_flow)
    st.dataframe(justification_df, width="stretch", hide_index=True)

    raw_all_flows_df = _render_all_flows_section(flows, key_suffix)
    _render_ex2_panel(selected_flow)
    _render_exports(selected_flow, raw_all_flows_df, capture_name, key_suffix)

    return selected_flow
