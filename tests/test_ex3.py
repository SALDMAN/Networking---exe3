"""Automated unit & integration tests for EX3-RUDP client, server, CC algorithms, and Dashboard v3."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

from scapy.layers.inet import IP, UDP
from scapy.packet import Raw

import v3_analyzer as v3
from client import ReliableUDPClient
from protocol import (
    MSG_ACK,
    MSG_DATA,
    MSG_FIN,
    MSG_FIN_ACK,
    MSG_SYN,
    MSG_SYN_ACK,
    RunConfig,
    encode_packet,
    make_packet,
    parse_config_file,
)
from server import ReliableUDPServer


def test_parse_config_file_windows_path(tmp_path: Path) -> None:
    cfg_file = tmp_path / "cfg.txt"
    cfg_file.write_text(
        'message:"C:\\Users\\test\\input.txt"\n'
        "maximum_msg_size:128\n"
        "window_size:3\n"
        "timeout:2.5\n"
        "dynamic message size:True\n"
        "cc:compound\n"
        "loss_prob:0.05\n"
        "delay_ms:40\n"
        "seed:99\n",
        encoding="utf-8",
    )
    cfg = parse_config_file(cfg_file)
    assert cfg.message_path == r"C:\Users\test\input.txt"
    assert cfg.maximum_msg_size == 128
    assert cfg.window_size == 3
    assert cfg.timeout == 2.5
    assert cfg.dynamic_message_size is True
    assert cfg.cc == "compound"
    assert cfg.loss_prob == 0.05
    assert cfg.delay_ms == 40.0
    assert cfg.seed == 99


def test_small_max_msg_size_and_utf8_reassembly(tmp_path: Path) -> None:
    """Verify exact byte-for-byte reassembly with tiny max_msg_size (7 bytes) and Hebrew UTF-8 text."""
    src = tmp_path / "hebrew.txt"
    payload_text = "שלום עולם! EX3 Transport Layer test 1234567890 — בדיקת חלוקה למקטעים קטנים.\n" * 4
    src.write_text(payload_text, encoding="utf-8")

    server = ReliableUDPServer(host="127.0.0.1", port=0, output_path=tmp_path / "out.txt", verbose=False)
    port = server.start_in_background()
    try:
        cfg = RunConfig(
            message_path=str(src),
            maximum_msg_size=7,
            window_size=3,
            timeout=0.3,
            dynamic_message_size=False,
            cc="none",
            loss_prob=0.0,
            delay_ms=0.0,
            jitter_ms=0.0,
            host="127.0.0.1",
            port=port,
        )
        stats = ReliableUDPClient(cfg, log_path=tmp_path / "small.jsonl", verbose=False).send_file()
        assert stats.total_segments > 30
        assert (tmp_path / "out.txt").read_bytes() == src.read_bytes()
    finally:
        server.stop()


def test_dynamic_message_size(tmp_path: Path) -> None:
    """Verify server dynamically updates max_msg_size in ACKs and client respects it."""
    src = tmp_path / "dyn.txt"
    src.write_bytes(b"A" * 1500)

    server = ReliableUDPServer(
        host="127.0.0.1",
        port=0,
        dynamic_sizes=[100, 50, 200],
        dynamic_step=2,
        output_path=tmp_path / "dyn_out.txt",
        verbose=False,
    )
    port = server.start_in_background()
    try:
        cfg = RunConfig(
            message_path=str(src),
            maximum_msg_size=120,
            window_size=2,
            timeout=0.3,
            dynamic_message_size=True,
            cc="none",
            loss_prob=0.0,
            delay_ms=0.0,
            jitter_ms=0.0,
            host="127.0.0.1",
            port=port,
        )
        ReliableUDPClient(cfg, log_path=tmp_path / "dyn.jsonl", verbose=False).send_file()
        assert (tmp_path / "dyn_out.txt").read_bytes() == src.read_bytes()
    finally:
        server.stop()


def test_controlled_loss_retransmission_and_logging(tmp_path: Path) -> None:
    """Verify controlled drops trigger retransmission, log DROPPED, and still reassemble identically."""
    src = tmp_path / "loss.txt"
    src.write_bytes(bytes(range(256)) * 6)

    server = ReliableUDPServer(host="127.0.0.1", port=0, output_path=tmp_path / "loss_out.txt", verbose=False)
    port = server.start_in_background()
    log_file = tmp_path / "loss.jsonl"
    try:
        cfg = RunConfig(
            message_path=str(src),
            maximum_msg_size=100,
            window_size=4,
            timeout=0.2,
            cc="none",
            loss_prob=0.0,
            delay_ms=0.0,
            jitter_ms=0.0,
            drop_seqs=[1, 4],
            host="127.0.0.1",
            port=port,
        )
        stats = ReliableUDPClient(cfg, log_path=log_file, verbose=False).send_file()
        assert (tmp_path / "loss_out.txt").read_bytes() == src.read_bytes()
        assert stats.dropped_packets == 2
        assert stats.retransmissions >= 2

        events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
        dropped_seqs = [e["seq"] for e in events if e.get("event_type") == "DROPPED"]
        assert dropped_seqs == [1, 4]
    finally:
        server.stop()


def test_cubic_and_compound_transfers(tmp_path: Path) -> None:
    """Verify both CUBIC and Compound TCP complete with exact bytes and full window logs."""
    src = tmp_path / "cc.txt"
    src.write_bytes(b"CongestionControlPayload1234567890" * 120)

    for algo in ("cubic", "compound"):
        server = ReliableUDPServer(host="127.0.0.1", port=0, output_path=None, verbose=False)
        port = server.start_in_background()
        log_file = tmp_path / f"{algo}.jsonl"
        try:
            cfg = RunConfig(
                message_path=str(src),
                maximum_msg_size=150,
                window_size=4,
                timeout=0.25,
                cc=algo,
                loss_prob=0.05,
                delay_ms=10.0,
                jitter_ms=3.0,
                seed=7,
                host="127.0.0.1",
                port=port,
            )
            stats = ReliableUDPClient(cfg, log_path=log_file, verbose=False).send_file()
            assert server.last_completed_bytes == src.read_bytes()
            assert stats.total_segments > 20

            events = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
            wcs = [e for e in events if e.get("event_type") == "WINDOW_CHANGE"]
            assert len(wcs) > 0
            if algo == "compound":
                assert any("dwnd" in e and "rtt_ms" in e for e in wcs)
        finally:
            server.stop()


def _make_scapy_udp(pkt_dict: dict, ts: float, from_client: bool = True):
    sport, dport = (50000, 5555) if from_client else (5555, 50000)
    pkt = IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=sport, dport=dport) / Raw(load=encode_packet(pkt_dict))
    pkt.time = ts
    return pkt


def test_v3_analyzer_pass_and_fail_detection() -> None:
    """Verify Dashboard v3 reconstructs timeline, flags anomalies, and runs PASS/FAIL checks."""
    # Valid capture with 1 dropped packet recovered by timeout
    packets: List = [
        _make_scapy_udp(make_packet(MSG_SYN, seq=0, ack=-1, max_msg_size=100, ts=1.0), 1.0, True),
        _make_scapy_udp(make_packet(MSG_SYN_ACK, seq=0, ack=-1, max_msg_size=100, rwnd=4, ts=1.01), 1.01, False),
        _make_scapy_udp(make_packet(MSG_ACK, seq=0, ack=-1, ts=1.02), 1.02, True),
        _make_scapy_udp(make_packet(MSG_DATA, seq=0, ack=-1, payload=b"hello", ts=1.03), 1.03, True),
        _make_scapy_udp(make_packet(MSG_ACK, seq=0, ack=0, rwnd=4, ts=1.04), 1.04, False),
        # seq=1 dropped in log, seq=2 arrives -> Sequence Gap
        _make_scapy_udp(make_packet(MSG_DATA, seq=2, ack=-1, payload=b"world", ts=1.05), 1.05, True),
        _make_scapy_udp(make_packet(MSG_ACK, seq=0, ack=0, rwnd=4, ts=1.06), 1.06, False),  # Duplicate ACK
        # Timeout retransmits seq=1
        _make_scapy_udp(make_packet(MSG_DATA, seq=1, ack=-1, payload=b"mid!!", ts=1.60), 1.60, True),
        _make_scapy_udp(make_packet(MSG_ACK, seq=0, ack=2, rwnd=4, ts=1.61), 1.61, False),
        _make_scapy_udp(make_packet(MSG_FIN, seq=3, ack=-1, total_bytes=15, ts=1.62), 1.62, True),
        _make_scapy_udp(make_packet(MSG_FIN_ACK, seq=3, ack=2, ts=1.63), 1.63, False),
    ]
    log_events = [
        {"event_type": "RUN_START", "ts": 1.0, "cc": "none", "window_size": 4, "rwnd": 4, "initial_wnd": 4},
        {"event_type": "DROPPED", "ts": 1.045, "seq": 1, "reason": "controlled_drop"},
        {"event_type": "TIMEOUT", "ts": 1.59, "seq": 1},
        {"event_type": "RETRANSMIT", "ts": 1.595, "seq": 1, "trigger": "timeout"},
    ]

    res = v3.extract_ex3_messages(packets, log_events=log_events)
    checks_by_name = {c["check"]: c for c in res["checks"]}
    assert checks_by_name["3-Way Handshake"]["status"] == "PASS"
    assert checks_by_name["Sequence Number Progression"]["status"] == "PASS"
    assert checks_by_name["Sliding / Congestion Window Compliance"]["status"] == "PASS"
    assert checks_by_name["Timeout -> Retransmission"]["status"] == "PASS"
    assert checks_by_name["Maximum Message Size Compliance"]["status"] == "PASS"

    # Verify flags on reconstructed messages
    all_flags = [f for m in res["messages"] for f in m["flags"]]
    assert "Sequence Gap" in all_flags
    assert "Duplicate ACK" in all_flags
    assert "Retransmission (after Log DROP)" in all_flags

    # Now test FAIL detection when window is exceeded (window=1 but 3 packets sent without ACK)
    bad_packets = [
        _make_scapy_udp(make_packet(MSG_SYN, seq=0, ack=-1, max_msg_size=100, ts=2.0), 2.0, True),
        _make_scapy_udp(make_packet(MSG_SYN_ACK, seq=0, ack=-1, max_msg_size=100, rwnd=1, ts=2.01), 2.01, False),
        _make_scapy_udp(make_packet(MSG_ACK, seq=0, ack=-1, ts=2.02), 2.02, True),
        _make_scapy_udp(make_packet(MSG_DATA, seq=0, ack=-1, payload=b"a", ts=2.03), 2.03, True),
        _make_scapy_udp(make_packet(MSG_DATA, seq=1, ack=-1, payload=b"b", ts=2.04), 2.04, True),
        _make_scapy_udp(make_packet(MSG_DATA, seq=2, ack=-1, payload=b"c", ts=2.05), 2.05, True),
    ]
    bad_res = v3.extract_ex3_messages(bad_packets)
    bad_checks = {c["check"]: c for c in bad_res["checks"]}
    assert bad_checks["Sliding / Congestion Window Compliance"]["status"] == "FAIL"
    assert "Frame 5" in bad_checks["Sliding / Congestion Window Compliance"]["evidence"]
