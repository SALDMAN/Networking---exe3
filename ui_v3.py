"""V3 Streamlit UI: EX3-RUDP Message Reconstruction, Automated Checks, and Congestion Control Graphs."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import v3_analyzer as v3

_APP_ROOT = Path(__file__).resolve().parent


def _resolve_local_log(rel_path: Optional[str]) -> Optional[Path]:
    if not rel_path:
        return None
    candidate = (_APP_ROOT / rel_path).resolve()
    try:
        candidate.relative_to(_APP_ROOT)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None


def _status_badge(status: str) -> str:
    if status == "PASS":
        return "✅ PASS"
    if status == "WARNING":
        return "⚠️ WARNING"
    return "❌ FAIL"


def _render_congestion_graphs(
    log_events: Sequence[Dict[str, Any]],
    title_prefix: str = "",
) -> None:
    """Render window-size-over-time and RTT charts from a client JSONL log."""
    window_changes = [e for e in log_events if e.get("event_type") == "WINDOW_CHANGE"]
    if not window_changes:
        st.info("No WINDOW_CHANGE events found in the uploaded log (e.g., fixed-window `cc=none` run).")
        return

    t0 = float(window_changes[0]["ts"])
    rows: List[Dict[str, Any]] = []
    for e in window_changes:
        rows.append(
            {
                "Time (s)": round(float(e["ts"]) - t0, 4),
                "Total Window (wnd)": float(e["new_wnd"]),
                "cwnd": float(e["cwnd"]) if e.get("cwnd") is not None else float(e["new_wnd"]),
                "dwnd": float(e["dwnd"]) if e.get("dwnd") is not None else None,
                "RTT (ms)": float(e["rtt_ms"]) if e.get("rtt_ms") is not None else None,
                "BaseRTT (ms)": float(e["base_rtt_ms"]) if e.get("base_rtt_ms") is not None else None,
                "Event": str(e.get("event", "")),
                "Seq/ACK": e.get("seq_or_ack"),
                "Algo": str(e.get("algo", "")),
            }
        )
    df = pd.DataFrame(rows)
    algo = df["Algo"].iloc[0] if not df.empty else "unknown"

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=df["Time (s)"],
            y=df["Total Window (wnd)"],
            mode="lines+markers",
            name="Effective Window (wnd)",
            line=dict(width=2.5),
            marker=dict(size=4),
        )
    )
    if df["dwnd"].notna().any():
        fig.add_trace(
            go.Scatter(
                x=df["Time (s)"],
                y=df["cwnd"],
                mode="lines",
                name="cwnd (Loss-based)",
                line=dict(dash="dash"),
            )
        )
        fig.add_trace(
            go.Scatter(
                x=df["Time (s)"],
                y=df["dwnd"],
                mode="lines",
                name="dwnd (Delay-based)",
                line=dict(dash="dot"),
            )
        )

    # Highlight TIMEOUT / LOSS events on the curve
    loss_df = df[df["Event"].str.contains("TIMEOUT|LOSS", case=False, na=False)]
    if not loss_df.empty:
        fig.add_trace(
            go.Scatter(
                x=loss_df["Time (s)"],
                y=loss_df["Total Window (wnd)"],
                mode="markers",
                name="Loss / Timeout Event",
                marker=dict(color="red", size=10, symbol="x"),
                text=loss_df["Event"],
            )
        )

    fig.update_layout(
        title=f"{title_prefix}Congestion Window Over Time ({algo.upper()})",
        xaxis_title="Elapsed Time (s)",
        yaxis_title="Window Size (packets)",
        height=380,
    )
    st.plotly_chart(fig, use_container_width=True)

    # If Compound TCP (or RTT data exists), show RTT vs BaseRTT
    rtt_df = df[df["RTT (ms)"].notna()]
    if not rtt_df.empty:
        fig_rtt = go.Figure()
        fig_rtt.add_trace(
            go.Scatter(
                x=rtt_df["Time (s)"],
                y=rtt_df["RTT (ms)"],
                mode="lines+markers",
                name="Measured RTT (ms)",
                marker=dict(size=4),
            )
        )
        if rtt_df["BaseRTT (ms)"].notna().any():
            fig_rtt.add_trace(
                go.Scatter(
                    x=rtt_df["Time (s)"],
                    y=rtt_df["BaseRTT (ms)"],
                    mode="lines",
                    name="BaseRTT (ms)",
                    line=dict(dash="dash", color="green"),
                )
            )
        fig_rtt.update_layout(
            title=f"{title_prefix}RTT vs BaseRTT Over Time ({algo.upper()})",
            xaxis_title="Elapsed Time (s)",
            yaxis_title="RTT (ms)",
            height=300,
        )
        st.plotly_chart(fig_rtt, use_container_width=True)


def render_v3_tab(packets: Sequence[Any], capture_name: str = "") -> None:
    """Render the Dashboard v3 Transport Protocol & Verification tab."""
    st.header("Transport Protocol Reconstruction & Verification (V3)")
    st.caption(
        "Reconstructs EX3-RUDP messages from the uploaded PCAP, correlates sender-side Log events "
        "(DROPPED / TIMEOUT / WINDOW_CHANGE), and runs automated PASS / WARNING / FAIL checks."
    )

    col_log1, col_log2 = st.columns(2)
    with col_log1:
        log_file = st.file_uploader(
            "Optional: Upload Client Log (.jsonl) for this PCAP",
            type=["jsonl", "json", "log", "txt"],
            key="v3_primary_log",
        )
    with col_log2:
        compare_log_file = st.file_uploader(
            "Optional: Upload Second Log (.jsonl) to compare CUBIC vs Compound TCP",
            type=["jsonl", "json", "log", "txt"],
            key="v3_compare_log",
        )

    log_events: List[Dict[str, Any]] = []
    primary_log_name = ""
    if log_file is not None:
        log_events = v3.parse_log_bytes(log_file.getvalue())
        primary_log_name = log_file.name
    else:
        preset_log = _resolve_local_log(st.query_params.get("log"))
        if preset_log is not None:
            log_events = v3.parse_log_bytes(preset_log.read_bytes())
            primary_log_name = preset_log.name
            st.caption(f"Loaded primary log: `{primary_log_name}`")

    compare_events: List[Dict[str, Any]] = []
    compare_log_name = ""
    if compare_log_file is not None:
        compare_events = v3.parse_log_bytes(compare_log_file.getvalue())
        compare_log_name = compare_log_file.name
    else:
        preset_cmp = _resolve_local_log(st.query_params.get("compare"))
        if preset_cmp is not None:
            compare_events = v3.parse_log_bytes(preset_cmp.read_bytes())
            compare_log_name = preset_cmp.name
            st.caption(f"Loaded comparison log: `{compare_log_name}`")

    analysis = v3.extract_ex3_messages(packets, log_events=log_events)
    messages = analysis["messages"]
    timeline = analysis["combined_timeline"]
    checks = analysis["checks"]
    log_summary = analysis["log_summary"]

    # 1. Automated Verification Summary
    st.subheader("1. Automated Protocol Verification")
    check_rows = [
        {
            "Check": c["check"],
            "Status": _status_badge(c["status"]),
            "Explanation": c["explanation"],
            "Frame / Event Evidence": c["evidence"],
        }
        for c in checks
    ]
    st.dataframe(pd.DataFrame(check_rows), use_container_width=True, hide_index=True)

    if not messages:
        st.warning(
            "No EX3-RUDP packets were detected in this PCAP. Capture traffic from client.py / server.py "
            "and upload it here."
        )
        return

    # 2. High-level metrics
    data_count = sum(1 for m in messages if m["type"] == "DATA")
    ack_count = sum(1 for m in messages if m["type"] == "ACK")
    retx_count = sum(1 for m in messages if any("Retransmission" in f for f in m["flags"]))
    dup_ack_count = sum(1 for m in messages if "Duplicate ACK" in m["flags"])
    gap_count = sum(1 for m in messages if "Sequence Gap" in m["flags"])
    dropped_count = len(log_summary["dropped_events"])
    timeout_count = len(log_summary["timeout_events"])

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    c1.metric("EX3 Messages", len(messages))
    c2.metric("DATA / ACK", f"{data_count} / {ack_count}")
    c3.metric("Retransmissions", retx_count)
    c4.metric("Duplicate ACKs", dup_ack_count)
    c5.metric("Sequence Gaps", gap_count)
    c6.metric("Log Drops / Timeouts", f"{dropped_count} / {timeout_count}")

    # 3. Reconstructed Message Timeline
    st.subheader("2. Reconstructed Message Process (PCAP + Log)")
    show_anomalies_only = st.checkbox("Show flagged / anomaly rows only", value=False)

    table_rows: List[Dict[str, Any]] = []
    for row in timeline:
        flags_str = ", ".join(row["flags"]) if row["flags"] else ""
        if show_anomalies_only and not flags_str:
            continue
        table_rows.append(
            {
                "Frame": str(row["frame"]) if row["frame"] is not None else "LOG",
                "Rel Time (s)": row["rel_ts"],
                "Source": row["src"],
                "Destination": row["dst"],
                "Type": row["type"],
                "Seq": row["seq"],
                "ACK": row["ack"],
                "Payload Size (B)": row["payload_len"],
                "Max Msg Size": str(row["max_msg_size"]) if row["max_msg_size"] is not None else "",
                "Flags": flags_str,
            }
        )

    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, height=380, hide_index=True)

    # Sequence progression scatter plot
    data_df = pd.DataFrame(
        [
            {
                "Rel Time (s)": m["rel_ts"],
                "Seq": m["seq"],
                "Category": "Retransmission" if any("Retransmission" in f for f in m["flags"]) else "Normal DATA",
                "Frame": m["frame"],
            }
            for m in messages
            if m["type"] == "DATA"
        ]
    )
    if not data_df.empty:
        fig_seq = px.scatter(
            data_df,
            x="Rel Time (s)",
            y="Seq",
            color="Category",
            hover_data=["Frame"],
            title=f"DATA Sequence Number Progression ({capture_name})",
            color_discrete_map={"Normal DATA": "#1f77b4", "Retransmission": "#d62728"},
        )
        fig_seq.update_layout(height=320)
        st.plotly_chart(fig_seq, use_container_width=True)

    # 4. Congestion Control Graphs (when Log uploaded)
    if log_events:
        st.subheader("3. Congestion Control Analysis (from Client Log)")
        run_end = log_summary["run_end"]
        if run_end:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Algorithm", str(run_end.get("cc", "")).upper())
            m2.metric("Total Time (s)", f"{run_end.get('total_time_s', 0):.3f}")
            m3.metric("Throughput (B/s)", f"{run_end.get('throughput_bps', 0):.1f}")
            m4.metric("Retx / Timeouts", f"{run_end.get('retransmissions', 0)} / {run_end.get('timeouts', 0)}")
        _render_congestion_graphs(log_events)

    # 5. Side-by-side CUBIC vs Compound TCP Comparison (when second log uploaded)
    if log_events and compare_events:
        st.subheader("4. CUBIC vs Compound TCP Comparison")

        def _summary_row(ev_list: Sequence[Dict[str, Any]], label: str) -> Dict[str, Any]:
            end = next((e for e in ev_list if e.get("event_type") == "RUN_END"), {})
            return {
                "Run": label,
                "Algorithm": str(end.get("cc", "unknown")).upper(),
                "Total Time (s)": end.get("total_time_s"),
                "Throughput (B/s)": end.get("throughput_bps"),
                "Retransmissions": end.get("retransmissions"),
                "Timeouts": end.get("timeouts"),
                "Dropped Packets": end.get("dropped_packets"),
            }

        comp_df = pd.DataFrame(
            [
                _summary_row(log_events, primary_log_name or "Run 1"),
                _summary_row(compare_events, compare_log_name or "Run 2"),
            ]
        )
        st.dataframe(comp_df, use_container_width=True, hide_index=True)

        fig_cmp = go.Figure()
        for ev_list, label in [
            (log_events, primary_log_name or "Run 1"),
            (compare_events, compare_log_name or "Run 2"),
        ]:
            wcs = [e for e in ev_list if e.get("event_type") == "WINDOW_CHANGE"]
            if not wcs:
                continue
            t0 = float(wcs[0]["ts"])
            algo = str(wcs[0].get("algo", label)).upper()
            fig_cmp.add_trace(
                go.Scatter(
                    x=[round(float(e["ts"]) - t0, 4) for e in wcs],
                    y=[float(e["new_wnd"]) for e in wcs],
                    mode="lines",
                    name=f"{algo} ({label})",
                    line=dict(width=2.5),
                )
            )
        fig_cmp.update_layout(
            title="Window Size Evolution: CUBIC vs Compound TCP",
            xaxis_title="Elapsed Time (s)",
            yaxis_title="Effective Window (packets)",
            height=380,
        )
        st.plotly_chart(fig_cmp, use_container_width=True)
