"""Run CUBIC and Compound TCP under identical network conditions and generate comparison graphs."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List

import plotly.graph_objects as go

from client import ReliableUDPClient, TransferStats
from protocol import RunConfig
from server import ReliableUDPServer


def _load_window_series(log_path: Path) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if obj.get("event_type") == "WINDOW_CHANGE":
            events.append(obj)
    return events


def run_single(
    algo: str,
    message_path: str,
    max_msg_size: int,
    timeout: float,
    loss_prob: float,
    delay_ms: float,
    seed: int,
    log_path: Path,
) -> TransferStats:
    """Start an ephemeral local server and execute one transfer with the given CC algorithm."""
    server = ReliableUDPServer(
        host="127.0.0.1",
        port=0,
        output_path=None,
        verbose=False,
    )
    bound_port = server.start_in_background()
    try:
        cfg = RunConfig(
            message_path=message_path,
            maximum_msg_size=max_msg_size,
            window_size=4,
            timeout=timeout,
            dynamic_message_size=False,
            cc=algo,
            loss_prob=loss_prob,
            delay_ms=delay_ms,
            seed=seed,
            host="127.0.0.1",
            port=bound_port,
        )
        client = ReliableUDPClient(cfg, log_path=log_path, verbose=True)
        stats = client.send_file()

        expected_bytes = Path(message_path).read_bytes()
        assert server.last_completed_bytes == expected_bytes, (
            f"Byte-for-byte mismatch for {algo}: "
            f"got {len(server.last_completed_bytes or b'')} vs {len(expected_bytes)}"
        )
        return stats
    finally:
        server.stop()


def build_comparison_charts(
    cubic_log: Path,
    compound_log: Path,
    out_dir: Path,
) -> None:
    """Generate interactive HTML (and PNG if matplotlib is installed) window comparison graphs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    cubic_series = _load_window_series(cubic_log)
    comp_series = _load_window_series(compound_log)

    fig = go.Figure()
    if cubic_series:
        t0 = float(cubic_series[0]["ts"])
        fig.add_trace(
            go.Scatter(
                x=[round(float(e["ts"]) - t0, 4) for e in cubic_series],
                y=[float(e["new_wnd"]) for e in cubic_series],
                mode="lines+markers",
                name="CUBIC (cwnd)",
                marker=dict(size=4),
            )
        )
    if comp_series:
        t0 = float(comp_series[0]["ts"])
        fig.add_trace(
            go.Scatter(
                x=[round(float(e["ts"]) - t0, 4) for e in comp_series],
                y=[float(e["new_wnd"]) for e in comp_series],
                mode="lines+markers",
                name="Compound TCP (cwnd + dwnd)",
                marker=dict(size=4),
            )
        )
        fig.add_trace(
            go.Scatter(
                x=[round(float(e["ts"]) - t0, 4) for e in comp_series],
                y=[float(e.get("cwnd", 0)) for e in comp_series],
                mode="lines",
                name="Compound cwnd",
                line=dict(dash="dash"),
            )
        )
        fig.add_trace(
            go.Scatter(
                x=[round(float(e["ts"]) - t0, 4) for e in comp_series],
                y=[float(e.get("dwnd", 0)) for e in comp_series],
                mode="lines",
                name="Compound dwnd",
                line=dict(dash="dot"),
            )
        )

    fig.update_layout(
        title="Congestion Window Over Time: CUBIC vs Compound TCP (Identical Network Conditions)",
        xaxis_title="Elapsed Time (s)",
        yaxis_title="Window Size (packets)",
        template="plotly_white",
    )
    html_path = out_dir / "cubic_vs_compound.html"
    fig.write_html(str(html_path))
    print(f"[COMPARE] Saved interactive chart: {html_path}")

    # Optional static PNG via matplotlib if installed
    try:
        import matplotlib.pyplot as plt  # type: ignore

        plt.figure(figsize=(10, 5))
        if cubic_series:
            t0 = float(cubic_series[0]["ts"])
            plt.plot(
                [float(e["ts"]) - t0 for e in cubic_series],
                [float(e["new_wnd"]) for e in cubic_series],
                label="CUBIC (cwnd)",
                linewidth=2,
            )
        if comp_series:
            t0 = float(comp_series[0]["ts"])
            plt.plot(
                [float(e["ts"]) - t0 for e in comp_series],
                [float(e["new_wnd"]) for e in comp_series],
                label="Compound TCP (wnd)",
                linewidth=2,
            )
            plt.plot(
                [float(e["ts"]) - t0 for e in comp_series],
                [float(e.get("dwnd", 0)) for e in comp_series],
                label="Compound dwnd",
                linestyle="--",
            )
        plt.title("CUBIC vs Compound TCP Window Evolution")
        plt.xlabel("Elapsed Time (s)")
        plt.ylabel("Window Size (packets)")
        plt.grid(True, alpha=0.3)
        plt.legend()
        png_path = out_dir / "cubic_vs_compound.png"
        plt.tight_layout()
        plt.savefig(png_path, dpi=150)
        plt.close()
        print(f"[COMPARE] Saved PNG chart: {png_path}")
    except ImportError:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare CUBIC vs Compound TCP under identical conditions")
    parser.add_argument("--message", default="input.txt", help="Input file path")
    parser.add_argument("--max-msg-size", type=int, default=120, help="Max payload size in bytes")
    parser.add_argument("--timeout", type=float, default=0.5, help="Timeout in seconds")
    parser.add_argument("--loss-prob", type=float, default=0.05, help="Sender-side DATA loss probability")
    parser.add_argument("--delay-ms", type=float, default=30.0, help="Sender-side delay in ms")
    parser.add_argument("--seed", type=int, default=42, help="Shared random seed")
    args = parser.parse_args()

    cubic_log = Path("logs/compare_cubic.jsonl")
    compound_log = Path("logs/compare_compound.jsonl")

    print("=== Running CUBIC ===")
    cubic_stats = run_single(
        "cubic", args.message, args.max_msg_size, args.timeout, args.loss_prob, args.delay_ms, args.seed, cubic_log
    )

    print("\n=== Running Compound TCP (Bonus) ===")
    comp_stats = run_single(
        "compound", args.message, args.max_msg_size, args.timeout, args.loss_prob, args.delay_ms, args.seed, compound_log
    )

    print("\n=== Comparison Summary ===")
    print(f"{'Metric':<22} | {'CUBIC':>14} | {'Compound TCP':>14}")
    print("-" * 56)
    print(f"{'Total Time (s)':<22} | {cubic_stats.total_time_s:>14.3f} | {comp_stats.total_time_s:>14.3f}")
    print(f"{'Throughput (B/s)':<22} | {cubic_stats.throughput_bps:>14.1f} | {comp_stats.throughput_bps:>14.1f}")
    print(f"{'Retransmissions':<22} | {cubic_stats.retransmissions:>14d} | {comp_stats.retransmissions:>14d}")
    print(f"{'Timeouts':<22} | {cubic_stats.timeouts:>14d} | {comp_stats.timeouts:>14d}")
    print(f"{'Dropped Packets':<22} | {cubic_stats.dropped_packets:>14d} | {comp_stats.dropped_packets:>14d}")

    build_comparison_charts(cubic_log, compound_log, Path("graphs"))


if __name__ == "__main__":
    main()
