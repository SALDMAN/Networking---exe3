"""Flow-aware AI Network Assistant combining V1 capture metrics and V2 flow features."""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Sequence, Tuple

import streamlit as st

_FLOW_SUMMARY_FIELDS: Tuple[str, ...] = (
    "flow_id",
    "display_label",
    "protocol",
    "has_ports",
    "client_ip",
    "client_port",
    "server_ip",
    "server_port",
    "detection_method",
    "start_time",
    "end_time",
    "flow_duration_s",
    "actual_packet_count",
    "analyzed_window_packets",
    "padded_slots",
    "c2s_packets",
    "s2c_packets",
    "c2s_bytes",
    "s2c_bytes",
    "total_bytes",
    "direction_switches",
    "max_client_burst",
    "max_server_burst",
    "mean_burst_packets",
    "c2s_byte_ratio",
    "c2s_to_s2c_byte_ratio",
    "iat_mean_ms",
    "iat_std_ms",
    "iat_max_ms",
    "payload_packet_ratio",
    "payload_bytes_total",
    "ex2_detected",
    "calc_requests",
    "gpt_requests",
    "error_responses",
    "duplicate_requests",
    "proxy_cache_hits",
    "proxy_cache_misses",
    "proxy_cache_bypasses",
    "server_from_cache_hits",
)

_SELECTED_FLOW_EXTRA_FIELDS: Tuple[str, ...] = (
    "packet_sizes_30",
    "packet_directions_30",
    "packet_iats_ms_30",
    "frame_numbers",
    "ex2_messages",
)

_SYSTEM_PROMPT: str = """אתה מומחה ניתוח רשתות (Network Analysis Expert).
המשתמש ישאל שאלה בשפה חופשית לגבי נתונים שחולצו מקובץ PCAP/PCAPNG:
- סיכום לכידה כללי (מספר חבילות, משך זמן, כתובות IP מובילות, התפלגות פרוטוקולים וטרנזקציות HTTP).
- סיכום זרימות (TCP/UDP/ICMP/ARP flows) כולל זיהוי Client/Server, מדדי תעבורה, ומאפייני מטא-דאטה בטוחים להצפנה (direction_switches, burst lengths, byte ratios, IAT stats, payload_packet_ratio).
- זרימה נבחרת (selected_flow) כולל וקטורים באורך קבוע של 30 חבילות (גדלים, כיוונים +1/-1/0, וזמני הגעה IAT) ופירוט הודעות EX2 ברמת האפליקציה (calc, gpt, שגיאות, בקשות כפולות, proxy_cache hits/misses/bypasses ו-server from_cache hits).

עליך לספק תשובה מדויקת המבוססת אך ורק על הנתונים שסופקו בקונטקסט, וחובה עליך לצרף Evidence מדויק (כגון מזהי Flow, מספרי Frames, זמנים, כתובות IP, או ערכי פיצ'רים) שעליו התבססת בתשובה.
אם אין מידע מספיק בנתונים כדי לענות על השאלה, ציין זאת במפורש ואל תמציא מידע."""


def _sanitize_json_value(value: Any) -> Any:
    """Recursively convert values into JSON-safe primitives without raw packets or bytes."""
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, dict):
        return {
            str(k): _sanitize_json_value(v)
            for k, v in value.items()
            if k != "raw_packets"
        }
    if isinstance(value, (list, tuple)):
        return [_sanitize_json_value(item) for item in value]
    return str(value)


def _extract_flow_summary(flow: Dict[str, Any]) -> Dict[str, Any]:
    """Build a compact JSON-safe summary dictionary for a single flow."""
    return {
        field: _sanitize_json_value(flow.get(field))
        for field in _FLOW_SUMMARY_FIELDS
        if field in flow
    }


def _extract_selected_flow_context(
    selected_flow: Optional[Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    """Build the full JSON-safe context for the selected flow, excluding raw packets."""
    if selected_flow is None:
        return None
    context = _extract_flow_summary(selected_flow)
    for field in _SELECTED_FLOW_EXTRA_FIELDS:
        if field in selected_flow:
            context[field] = _sanitize_json_value(selected_flow[field])
    return context


def build_ai_context(
    v1_summary: Dict[str, Any],
    flows: Sequence[Dict[str, Any]],
    selected_flow: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Combine V1 capture stats/HTTP and V2 flow/feature data into JSON-safe AI context."""
    top_ips: List[List[Any]] = [
        [str(ip), int(count)]
        for ip, count in v1_summary["ip_count"].most_common(5)
    ]
    top_protocols: List[List[Any]] = [
        [str(proto), int(count)]
        for proto, count in v1_summary["protocol_count"].most_common()
    ]

    return {
        "packet_count": int(v1_summary["packet_count"]),
        "duration_seconds": round(float(v1_summary["duration"]), 2),
        "top_ips": top_ips,
        "top_protocols": top_protocols,
        "http_transactions": _sanitize_json_value(v1_summary["transactions"]),
        "all_flows_summary": [_extract_flow_summary(flow) for flow in flows],
        "selected_flow": _extract_selected_flow_context(selected_flow),
    }


def _load_optional_dotenv() -> None:
    """Load environment variables from an optional .env file if python-dotenv is installed."""
    try:
        from dotenv import load_dotenv

        load_dotenv()
    except ImportError:
        pass


def render_ai_tab(
    v1_summary: Dict[str, Any],
    flows: Sequence[Dict[str, Any]],
    selected_flow: Optional[Dict[str, Any]],
) -> None:
    """Render Tab 3 (AI Network Assistant) preserving V1 Hebrew UX with V2 flow context."""
    _load_optional_dotenv()

    st.subheader("🤖 AI Network Assistant (Natural Language Queries)")
    st.write(
        "שאל אותי שאלות על הקובץ בשפה חופשית "
        "(לדוגמה: איזו בקשה הייתה הכי איטית? כמה בקשות נשלחו ל-Host מסוים?)"
    )

    if selected_flow is not None:
        st.info(f"הקשר פעיל לניתוח: **{selected_flow['display_label']}** (בנוסף לסיכום כל הזרימות והלכידה).")
    else:
        st.info("הקשר פעיל לניתוח: סיכום כלל הלכידה וכל הזרימות (לא נבחרה זרימה ספציפית בלשונית V2).")

    user_query = st.text_input(
        "הקלד שאלה כאן:",
        placeholder="לדוגמה: איזו בקשה הייתה הכי איטית?",
    )

    if not user_query:
        return

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        st.warning("לא נמצא GEMINI_API_KEY במשתני הסביבה או בקובץ .env.")
        st.info(
            "טיפ: הגדר GEMINI_API_KEY בקובץ .env (לא להעלות ל-ZIP) או במשתני הסביבה, "
            "ולאחר מכן נסה שוב. לשוניות V1 ו-V2 ממשיכות לעבוד כרגיל גם ללא מפתח API."
        )
        return

    ai_context = build_ai_context(v1_summary, flows, selected_flow)

    try:
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=api_key)
        with st.spinner("מנתח את הנתונים בעזרת AI..."):
            response = client.models.generate_content(
                model="gemini-3.5-flash-lite",
                contents=(
                    f"Network Data Context:\n{json.dumps(ai_context, indent=2, ensure_ascii=False)}"
                    f"\n\nUser Question: {user_query}"
                ),
                config=types.GenerateContentConfig(
                    system_instruction=_SYSTEM_PROMPT,
                    temperature=0.0,
                ),
            )
            ai_answer = response.text
            st.markdown("### תשובת ה-AI:")
            st.write(ai_answer)
    except Exception as exc:
        st.error(f"שגיאה בהתחברות ל-Gemini API: {exc}")
        st.info(
            "טיפ: ודא שספריית google-genai מותקנת ושה-API Key תקין ומוגדר כראוי בסביבת העבודה שלך."
        )
