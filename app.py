"""Streamlit entrypoint for Wireshark Analyzer v3 (V1 Overview, V2 Flow Features, V3 Transport Protocol, AI Assistant)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import streamlit as st

import ai_assistant
import flow_analyzer as fa
import ui_v1
import ui_v2
import ui_v3

_APP_ROOT = Path(__file__).resolve().parent


def _resolve_local_file(rel_path: Optional[str]) -> Optional[Path]:
    """Safely resolve a relative path inside the project directory."""
    if not rel_path:
        return None
    candidate = (_APP_ROOT / rel_path).resolve()
    try:
        candidate.relative_to(_APP_ROOT)
    except ValueError:
        return None
    return candidate if candidate.is_file() else None

st.set_page_config(
    page_title="Wireshark Analyzer v3",
    page_icon="🖧",
    layout="wide",
)


@st.cache_data(show_spinner=False)
def _parse_and_analyze_capture(
    raw_bytes: bytes,
) -> Tuple[List[Any], Dict[str, Any], List[Dict[str, Any]]]:
    """Parse raw PCAP/PCAPNG bytes once and compute cached packets, V1, and V2 summaries."""
    packets = fa.parse_pcap_bytes(raw_bytes)
    v1_summary = ui_v1.summarize_capture(packets)
    flows = fa.analyze_flows(packets)
    return packets, v1_summary, flows


def main() -> None:
    """Render the Wireshark Analyzer v3 dashboard."""
    st.title("🖧 Wireshark Analyzer v3")
    st.write("Upload a PCAP or PCAPNG file (and optional EX3 client `.jsonl` log in the V3 tab)")

    uploaded_file = st.file_uploader(
        "Choose PCAP or PCAPNG file",
        type=["pcap", "pcapng"],
    )

    if uploaded_file is not None:
        raw_bytes = uploaded_file.getvalue()
        capture_name = uploaded_file.name
    else:
        preset_path = _resolve_local_file(st.query_params.get("pcap"))
        if preset_path is None:
            st.info("Please upload a PCAP or PCAPNG file to begin analysis.")
            return
        raw_bytes = preset_path.read_bytes()
        capture_name = preset_path.name
        st.caption(f"Loaded capture: `{capture_name}`")

    if not raw_bytes:
        st.warning("The uploaded file is empty.")
        return

    try:
        with st.spinner("Parsing capture and extracting flow & protocol features..."):
            packets, v1_summary, flows = _parse_and_analyze_capture(raw_bytes)
    except Exception as exc:
        st.error(f"Failed to parse PCAP/PCAPNG capture: {exc}")
        return

    if v1_summary["packet_count"] == 0:
        st.warning("The uploaded file contains no packets.")
        return

    tab_v1, tab_v2, tab_v3, tab_ai = st.tabs(
        [
            "Overview & HTTP (V1)",
            "Flow & Feature Analysis (V2)",
            "Transport Protocol & Verification (V3)",
            "AI Network Assistant",
        ]
    )

    with tab_v1:
        ui_v1.render_v1_tab(v1_summary)

    with tab_v2:
        selected_flow = ui_v2.render_v2_tab(flows, capture_name=capture_name)
        st.session_state["selected_flow"] = selected_flow

    with tab_v3:
        ui_v3.render_v3_tab(packets, capture_name=capture_name)

    with tab_ai:
        ai_assistant.render_ai_tab(v1_summary, flows, selected_flow)


main()
