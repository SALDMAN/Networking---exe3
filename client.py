"""Reliable UDP Client implementing EX3-RUDP (Handshake, Sliding Window, Timeout, CUBIC & Compound TCP)."""

from __future__ import annotations

import argparse
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from congestion import BaseCongestionController, build_congestion_controller
from net_emulation import EventLogger, SenderNetworkEmulator
from protocol import (
    MAX_RWND_PACKETS,
    MSG_ACK,
    MSG_DATA,
    MSG_FIN,
    MSG_FIN_ACK,
    MSG_SYN,
    MSG_SYN_ACK,
    RunConfig,
    decode_packet,
    encode_packet,
    make_packet,
    parse_config_file,
)


@dataclass
class TransferStats:
    """Summary statistics collected for a completed client transfer."""

    algorithm: str
    file_size_bytes: int
    total_segments: int
    total_time_s: float
    throughput_bps: float
    retransmissions: int
    timeouts: int
    dropped_packets: int
    dup_acks_received: int
    log_path: Optional[str]


class ReliableUDPClient:
    """Application-layer reliable transport client over UDP."""

    def __init__(
        self,
        config: RunConfig,
        log_path: Optional[str | Path] = None,
        verbose: bool = True,
    ) -> None:
        self.config = config
        self.log_path = Path(log_path) if log_path else None
        self.verbose = verbose
        self.logger = EventLogger(self.log_path)

    def _log_console(self, msg: str) -> None:
        if self.verbose:
            print(f"[CLIENT] {msg}", flush=True)

    def _handshake(
        self,
        sock: socket.socket,
        dest: tuple[str, int],
        total_bytes: int,
        max_retries: int = 8,
    ) -> tuple[int, int]:
        """Perform 3-Way Handshake (SYN -> SYN_ACK -> ACK) with timeout/retry."""
        syn_pkt = make_packet(
            MSG_SYN,
            seq=0,
            ack=-1,
            max_msg_size=self.config.maximum_msg_size,
            dynamic_msg_size=self.config.dynamic_message_size,
            total_bytes=total_bytes,
        )
        raw_syn = encode_packet(syn_pkt)

        sock.settimeout(min(1.0, self.config.timeout))
        for attempt in range(1, max_retries + 1):
            sock.sendto(raw_syn, dest)
            self._log_console(f"Sent SYN (attempt {attempt}/{max_retries})")
            deadline = time.monotonic() + self.config.timeout
            while time.monotonic() < deadline:
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                pkt = decode_packet(raw)
                if pkt is not None and pkt["type"] == MSG_SYN_ACK:
                    negotiated_max = max(1, int(pkt.get("max_msg_size", self.config.maximum_msg_size)))
                    server_rwnd = min(MAX_RWND_PACKETS, max(1, int(pkt.get("rwnd", self.config.rwnd))))
                    ack_pkt = make_packet(MSG_ACK, seq=0, ack=-1)
                    sock.sendto(encode_packet(ack_pkt), dest)
                    self._log_console(
                        f"Received SYN_ACK (max_msg_size={negotiated_max}, rwnd={server_rwnd}) -> Sent ACK"
                    )
                    return negotiated_max, server_rwnd

            self.logger.log(
                {
                    "event_type": "HANDSHAKE_TIMEOUT",
                    "ts": time.time(),
                    "attempt": attempt,
                }
            )

        raise TimeoutError(f"3-Way Handshake failed after {max_retries} attempts.")

    def _teardown(
        self,
        sock: socket.socket,
        dest: tuple[str, int],
        total_segments: int,
        total_bytes: int,
        max_retries: int = 5,
    ) -> None:
        """Send FIN and wait for FIN_ACK with retries."""
        fin_pkt = make_packet(
            MSG_FIN,
            seq=total_segments,
            ack=-1,
            total_bytes=total_bytes,
        )
        raw_fin = encode_packet(fin_pkt)
        sock.settimeout(min(0.5, self.config.timeout))

        for _ in range(max_retries):
            sock.sendto(raw_fin, dest)
            deadline = time.monotonic() + max(0.3, min(1.0, self.config.timeout))
            while time.monotonic() < deadline:
                try:
                    raw, _ = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                pkt = decode_packet(raw)
                if pkt is not None and pkt["type"] == MSG_FIN_ACK:
                    self._log_console("Received FIN_ACK -> Transfer complete.")
                    return

    def send_file(self) -> TransferStats:
        """Execute full reliable transfer and return summary TransferStats."""
        file_path = Path(self.config.message_path)
        if not file_path.is_file():
            raise FileNotFoundError(f"Input file not found: {file_path}")
        file_bytes = file_path.read_bytes()
        total_bytes = len(file_bytes)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        dest = (self.config.host, int(self.config.port))

        try:
            current_max_msg_size, server_rwnd = self._handshake(sock, dest, total_bytes)
            effective_rwnd = min(server_rwnd, self.config.rwnd, MAX_RWND_PACKETS)

            controller: BaseCongestionController = build_congestion_controller(
                cc_name=self.config.cc,
                window_size=self.config.window_size,
                rwnd=effective_rwnd,
                log_fn=self.logger.log,
            )

            self.logger.log(
                {
                    "event_type": "RUN_START",
                    "ts": time.time(),
                    "cc": self.config.cc,
                    "window_size": self.config.window_size,
                    "rwnd": effective_rwnd,
                    "initial_wnd": controller.raw_window(),
                    "max_msg_size": current_max_msg_size,
                    "timeout": self.config.timeout,
                    "dynamic_message_size": self.config.dynamic_message_size,
                    "loss_prob": self.config.loss_prob,
                    "delay_ms": self.config.delay_ms,
                    "jitter_ms": self.config.jitter_ms,
                    "seed": self.config.seed,
                    "drop_seqs": list(self.config.drop_seqs),
                    "file_size": total_bytes,
                }
            )

            emulator = SenderNetworkEmulator(
                sock=sock,
                dest=dest,
                loss_prob=self.config.loss_prob,
                delay_ms=self.config.delay_ms,
                jitter_ms=self.config.jitter_ms,
                seed=self.config.seed,
                drop_seqs=self.config.drop_seqs,
                logger=self.logger,
            )

            base = 0
            next_seq = 0
            file_offset = 0
            segments: Dict[int, bytes] = {}
            send_times: Dict[int, float] = {}
            retransmitted_seqs: Set[int] = set()

            timer_start: Optional[float] = None
            dup_ack_count = 0
            retransmissions = 0
            timeouts = 0
            dup_acks_total = 0

            sock.settimeout(0.01)
            transfer_start = time.monotonic()

            try:
                while file_offset < total_bytes or base < next_seq:
                    # 1. Fill the sliding window up to controller.effective_window()
                    while (
                        file_offset < total_bytes
                        and (next_seq - base) < controller.effective_window()
                    ):
                        chunk = file_bytes[file_offset : file_offset + current_max_msg_size]
                        file_offset += len(chunk)
                        segments[next_seq] = chunk

                        pkt = make_packet(
                            MSG_DATA,
                            seq=next_seq,
                            ack=-1,
                            payload=chunk,
                        )
                        send_times[next_seq] = time.monotonic()
                        emulator.send_data(next_seq, encode_packet(pkt))

                        if base == next_seq:
                            timer_start = time.monotonic()
                        next_seq += 1

                    # 2. Drain any incoming ACKs without blocking long
                    while True:
                        try:
                            raw, _ = sock.recvfrom(65535)
                        except socket.timeout:
                            break
                        pkt = decode_packet(raw)
                        if pkt is None or pkt["type"] != MSG_ACK:
                            continue

                        if self.config.dynamic_message_size and "max_msg_size" in pkt:
                            new_max = max(1, int(pkt["max_msg_size"]))
                            if new_max != current_max_msg_size:
                                current_max_msg_size = new_max
                                self._log_console(
                                    f"Updated current_max_msg_size -> {current_max_msg_size} bytes"
                                )

                        if "rwnd" in pkt:
                            controller.update_rwnd(int(pkt["rwnd"]))

                        ack_num = int(pkt["ack"])

                        if ack_num >= base:
                            # New cumulative ACK advancing the window
                            rtt_s: Optional[float] = None
                            if ack_num in send_times and ack_num not in retransmitted_seqs:
                                rtt_s = max(0.0001, time.monotonic() - send_times[ack_num])

                            base = ack_num + 1
                            dup_ack_count = 0
                            controller.on_ack(ack_num, rtt_s)

                            if base < next_seq:
                                # Shift timer to the new oldest unacknowledged packet
                                timer_start = time.monotonic()
                            else:
                                timer_start = None

                        elif ack_num == base - 1 and base < next_seq:
                            # Duplicate ACK for oldest unacknowledged packet
                            dup_ack_count += 1
                            dup_acks_total += 1
                            if dup_ack_count == 3 and base in segments:
                                retransmissions += 1
                                retransmitted_seqs.add(base)
                                controller.on_loss(base)
                                self.logger.log(
                                    {
                                        "event_type": "RETRANSMIT",
                                        "ts": time.time(),
                                        "seq": base,
                                        "trigger": "fast_retransmit",
                                    }
                                )
                                retx_pkt = make_packet(
                                    MSG_DATA,
                                    seq=base,
                                    ack=-1,
                                    payload=segments[base],
                                )
                                emulator.send_data(base, encode_packet(retx_pkt))
                                timer_start = time.monotonic()
                        else:
                            # Old ACK (< base - 1): ignore
                            pass

                    # 3. Check single retransmission timer for oldest unacknowledged packet (base)
                    if (
                        timer_start is not None
                        and base < next_seq
                        and (time.monotonic() - timer_start) >= self.config.timeout
                    ):
                        timeouts += 1
                        retransmissions += 1
                        retransmitted_seqs.add(base)
                        self.logger.log(
                            {
                                "event_type": "TIMEOUT",
                                "ts": time.time(),
                                "seq": base,
                            }
                        )
                        controller.on_timeout(base)
                        self.logger.log(
                            {
                                "event_type": "RETRANSMIT",
                                "ts": time.time(),
                                "seq": base,
                                "trigger": "timeout",
                            }
                        )
                        retx_pkt = make_packet(
                            MSG_DATA,
                            seq=base,
                            ack=-1,
                            payload=segments[base],
                        )
                        emulator.send_data(base, encode_packet(retx_pkt))
                        timer_start = time.monotonic()
                        dup_ack_count = 0
            finally:
                emulator.close(flush=False)

            total_time_s = max(1e-6, time.monotonic() - transfer_start)
            throughput_bps = total_bytes / total_time_s

            self._teardown(sock, dest, total_segments=next_seq, total_bytes=total_bytes)

            self.logger.log(
                {
                    "event_type": "RUN_END",
                    "ts": time.time(),
                    "cc": self.config.cc,
                    "file_size": total_bytes,
                    "total_segments": next_seq,
                    "total_time_s": round(total_time_s, 4),
                    "throughput_bps": round(throughput_bps, 2),
                    "retransmissions": retransmissions,
                    "timeouts": timeouts,
                    "dropped_packets": emulator.dropped_count,
                    "dup_acks_received": dup_acks_total,
                }
            )

            stats = TransferStats(
                algorithm=self.config.cc,
                file_size_bytes=total_bytes,
                total_segments=next_seq,
                total_time_s=total_time_s,
                throughput_bps=throughput_bps,
                retransmissions=retransmissions,
                timeouts=timeouts,
                dropped_packets=emulator.dropped_count,
                dup_acks_received=dup_acks_total,
                log_path=str(self.log_path) if self.log_path else None,
            )
            self._log_console(
                f"Done ({stats.algorithm}): {stats.file_size_bytes} B in {stats.total_segments} segs | "
                f"time={stats.total_time_s:.3f}s | throughput={stats.throughput_bps:.1f} B/s | "
                f"retx={stats.retransmissions} | timeouts={stats.timeouts} | dropped={stats.dropped_packets}"
            )
            return stats
        finally:
            sock.close()


def prompt_interactive_config() -> RunConfig:
    """Prompt the user interactively for transfer settings (supports user input requirement)."""
    print("=== EX3 Reliable UDP Client (Interactive Mode) ===")
    cfg = RunConfig()
    cfg.message_path = input(f"Input file path [{cfg.message_path}]: ").strip() or cfg.message_path
    cfg.host = input(f"Server host [{cfg.host}]: ").strip() or cfg.host
    port_in = input(f"Server port [{cfg.port}]: ").strip()
    if port_in:
        cfg.port = int(port_in)
    max_in = input(f"Maximum message size in bytes [{cfg.maximum_msg_size}]: ").strip()
    if max_in:
        cfg.maximum_msg_size = max(1, int(max_in))
    wnd_in = input(f"Window size in packets [{cfg.window_size}]: ").strip()
    if wnd_in:
        cfg.window_size = max(1, int(wnd_in))
    to_in = input(f"Timeout in seconds [{cfg.timeout}]: ").strip()
    if to_in:
        cfg.timeout = max(0.05, float(to_in))
    dyn_in = input(f"Dynamic message size (True/False) [{cfg.dynamic_message_size}]: ").strip()
    if dyn_in:
        cfg.dynamic_message_size = dyn_in.lower() in {"true", "1", "yes", "y"}
    cc_in = input(f"Congestion control (none/cubic/compound) [{cfg.cc}]: ").strip().lower()
    if cc_in in {"none", "cubic", "compound"}:
        cfg.cc = cc_in
    loss_in = input(f"Packet loss probability 0.0-0.1 [{cfg.loss_prob}]: ").strip()
    if loss_in:
        cfg.loss_prob = max(0.0, min(1.0, float(loss_in)))
    delay_in = input(f"Delay in ms [{cfg.delay_ms}]: ").strip()
    if delay_in:
        cfg.delay_ms = max(0.0, float(delay_in))
    seed_in = input(f"Random seed [{cfg.seed}]: ").strip()
    if seed_in:
        cfg.seed = int(seed_in)
    return cfg


def main() -> None:
    parser = argparse.ArgumentParser(description="EX3 Reliable UDP Client")
    parser.add_argument("--config", help="Path to input configuration file (e.g. config.txt)")
    parser.add_argument("--interactive", action="store_true", help="Prompt interactively for parameters")
    parser.add_argument("--host", help="Override server IP")
    parser.add_argument("--port", type=int, help="Override server UDP port")
    parser.add_argument("--message", help="Override input file path")
    parser.add_argument("--max-msg-size", type=int, help="Override maximum_msg_size (bytes)")
    parser.add_argument("--window-size", type=int, help="Override window_size (packets)")
    parser.add_argument("--timeout", type=float, help="Override timeout (seconds)")
    parser.add_argument("--dynamic-msg-size", action="store_true", help="Enable dynamic message size")
    parser.add_argument("--cc", choices=["none", "cubic", "compound"], help="Congestion control algorithm")
    parser.add_argument("--loss-prob", type=float, help="Sender-side DATA loss probability (0.0-0.1)")
    parser.add_argument("--delay-ms", type=float, help="Sender-side propagation delay in ms")
    parser.add_argument("--seed", type=int, help="Random seed for reproducible loss/delay")
    parser.add_argument("--drop-seqs", help="Comma-separated seq numbers to drop once (controlled loss)")
    parser.add_argument("--log", default=None, help="Path to save JSONL event log")
    parser.add_argument("--quiet", action="store_true", help="Reduce console output")
    args = parser.parse_args()

    if args.interactive:
        cfg = prompt_interactive_config()
    elif args.config:
        cfg = parse_config_file(args.config)
    elif args.message:
        cfg = RunConfig(message_path=args.message)
    else:
        cfg = prompt_interactive_config()

    # Apply explicit CLI overrides
    if args.host:
        cfg.host = args.host
    if args.port is not None:
        cfg.port = args.port
    if args.message:
        cfg.message_path = args.message
    if args.max_msg_size is not None:
        cfg.maximum_msg_size = max(1, args.max_msg_size)
    if args.window_size is not None:
        cfg.window_size = max(1, args.window_size)
    if args.timeout is not None:
        cfg.timeout = max(0.05, args.timeout)
    if args.dynamic_msg_size:
        cfg.dynamic_message_size = True
    if args.cc:
        cfg.cc = args.cc
    if args.loss_prob is not None:
        cfg.loss_prob = args.loss_prob
    if args.delay_ms is not None:
        cfg.delay_ms = args.delay_ms
    if args.seed is not None:
        cfg.seed = args.seed
    if args.drop_seqs:
        cfg.drop_seqs = [int(x.strip()) for x in args.drop_seqs.split(",") if x.strip()]

    log_path = args.log or f"logs/run_{cfg.cc}_{int(time.time())}.jsonl"
    client = ReliableUDPClient(cfg, log_path=log_path, verbose=not args.quiet)
    client.send_file()


if __name__ == "__main__":
    main()
