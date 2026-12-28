"""Reliable UDP Server implementing EX3-RUDP (3-Way Handshake, Cumulative ACKs, Reassembly)."""

from __future__ import annotations

import argparse
import socket
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from protocol import (
    MAX_RWND_PACKETS,
    MSG_ACK,
    MSG_DATA,
    MSG_FIN,
    MSG_FIN_ACK,
    MSG_SYN,
    MSG_SYN_ACK,
    decode_packet,
    encode_packet,
    extract_payload,
    make_packet,
)

ClientAddr = Tuple[str, int]


@dataclass
class ClientSession:
    """Tracks per-client connection, out-of-order buffer, and reassembly state."""

    addr: ClientAddr
    max_msg_size: int
    rwnd: int = MAX_RWND_PACKETS
    dynamic_msg_size: bool = False
    total_bytes: Optional[int] = None
    state: str = "SYN_RECEIVED"
    expected_seq: int = 0
    highest_contiguous_seq: int = -1
    out_of_order_buffer: Dict[int, bytes] = field(default_factory=dict)
    reassembled_chunks: List[bytes] = field(default_factory=list)
    ack_count: int = 0
    duplicate_packets: int = 0
    out_of_order_packets: int = 0
    size_violations: int = 0
    completed: bool = False
    reassembled_bytes: bytes = b""


class ReliableUDPServer:
    """Application-layer reliable transport server over UDP."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5555,
        max_msg_size: Optional[int] = None,
        rwnd: int = MAX_RWND_PACKETS,
        dynamic_sizes: Optional[Sequence[int]] = None,
        dynamic_step: int = 5,
        output_path: Optional[str | Path] = "received_output.txt",
        verbose: bool = True,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.configured_max_msg_size = max_msg_size
        self.rwnd = min(MAX_RWND_PACKETS, max(1, int(rwnd)))
        self.dynamic_sizes: List[int] = [max(1, int(x)) for x in (dynamic_sizes or [300, 150, 400, 200])]
        self.dynamic_step = max(1, int(dynamic_step))
        self.output_path = Path(output_path) if output_path else None
        self.verbose = verbose

        self.sock: Optional[socket.socket] = None
        self.sessions: Dict[ClientAddr, ClientSession] = {}
        self.last_completed_bytes: Optional[bytes] = None
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def _log(self, msg: str) -> None:
        if self.verbose:
            print(f"[SERVER] {msg}", flush=True)

    def start_in_background(self) -> int:
        """Bind UDP socket and run receive loop in a daemon thread; returns bound port."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        self._log(f"Listening on UDP {self.host}:{self.port} (rwnd={self.rwnd})")
        return self.port

    def serve_forever(self) -> None:
        """Bind UDP socket and serve requests in the foreground until Ctrl+C."""
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((self.host, self.port))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self._stop_event.clear()
        self._log(f"Listening on UDP {self.host}:{self.port} (rwnd={self.rwnd})")
        try:
            self._serve_loop()
        except KeyboardInterrupt:
            self._log("Shutting down on KeyboardInterrupt.")
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _serve_loop(self) -> None:
        assert self.sock is not None
        while not self._stop_event.is_set():
            try:
                raw, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break

            pkt = decode_packet(raw)
            if pkt is None:
                continue
            self._handle_packet(pkt, addr)

    def _send(self, pkt: dict, addr: ClientAddr) -> None:
        assert self.sock is not None
        self.sock.sendto(encode_packet(pkt), addr)

    def _next_dynamic_size(self, session: ClientSession) -> int:
        idx = (session.ack_count // self.dynamic_step) % len(self.dynamic_sizes)
        return self.dynamic_sizes[idx]

    def _handle_packet(self, pkt: dict, addr: ClientAddr) -> None:
        msg_type = pkt["type"]

        if msg_type == MSG_SYN:
            self._handle_syn(pkt, addr)
        elif msg_type == MSG_ACK:
            self._handle_handshake_ack(pkt, addr)
        elif msg_type == MSG_DATA:
            self._handle_data(pkt, addr)
        elif msg_type == MSG_FIN:
            self._handle_fin(pkt, addr)

    def _handle_syn(self, pkt: dict, addr: ClientAddr) -> None:
        existing = self.sessions.get(addr)
        if existing is not None and existing.state == "SYN_RECEIVED":
            # Duplicate SYN (SYN_ACK was likely lost) -> re-send SYN_ACK
            syn_ack = make_packet(
                MSG_SYN_ACK,
                seq=0,
                ack=-1,
                max_msg_size=existing.max_msg_size,
                rwnd=existing.rwnd,
            )
            self._send(syn_ack, addr)
            self._log(f"Duplicate SYN from {addr} -> re-sent SYN_ACK")
            return

        client_max = int(pkt.get("max_msg_size", 400))
        effective_max = (
            min(self.configured_max_msg_size, client_max)
            if self.configured_max_msg_size is not None
            else client_max
        )
        effective_max = max(1, effective_max)
        dynamic_flag = bool(pkt.get("dynamic_msg_size", False))
        total_bytes = pkt.get("total_bytes")

        session = ClientSession(
            addr=addr,
            max_msg_size=effective_max,
            rwnd=self.rwnd,
            dynamic_msg_size=dynamic_flag,
            total_bytes=int(total_bytes) if total_bytes is not None else None,
        )
        self.sessions[addr] = session

        syn_ack = make_packet(
            MSG_SYN_ACK,
            seq=0,
            ack=-1,
            max_msg_size=session.max_msg_size,
            rwnd=session.rwnd,
        )
        self._send(syn_ack, addr)
        self._log(
            f"SYN from {addr} -> SYN_ACK (max_msg_size={session.max_msg_size}, "
            f"rwnd={session.rwnd}, dynamic={session.dynamic_msg_size})"
        )

    def _handle_handshake_ack(self, pkt: dict, addr: ClientAddr) -> None:
        session = self.sessions.get(addr)
        if session is None:
            return
        if session.state == "SYN_RECEIVED":
            session.state = "ESTABLISHED"
            self._log(f"Handshake complete with {addr} (ESTABLISHED)")

    def _handle_data(self, pkt: dict, addr: ClientAddr) -> None:
        session = self.sessions.get(addr)
        if session is None:
            return
        if session.state == "SYN_RECEIVED":
            # Final handshake ACK was lost, client already started DATA -> accept
            session.state = "ESTABLISHED"
            self._log(f"Implicit handshake completion on DATA seq={pkt['seq']} from {addr}")

        seq = int(pkt["seq"])
        payload = extract_payload(pkt)

        if len(payload) > session.max_msg_size and not session.dynamic_msg_size:
            session.size_violations += 1
            self._log(
                f"WARNING: seq={seq} payload_len={len(payload)} exceeds max_msg_size={session.max_msg_size}"
            )

        if seq < session.expected_seq or seq in session.out_of_order_buffer:
            # Duplicate DATA packet: ignore payload, still send cumulative ACK
            session.duplicate_packets += 1
        elif seq == session.expected_seq:
            session.reassembled_chunks.append(payload)
            session.expected_seq += 1
            # Drain any consecutive buffered out-of-order segments
            while session.expected_seq in session.out_of_order_buffer:
                buffered_payload = session.out_of_order_buffer.pop(session.expected_seq)
                session.reassembled_chunks.append(buffered_payload)
                session.expected_seq += 1
            session.highest_contiguous_seq = session.expected_seq - 1
        else:
            # Out-of-order segment: buffer it without advancing cumulative ACK
            session.out_of_order_buffer[seq] = payload
            session.out_of_order_packets += 1

        session.ack_count += 1
        updated_max: Optional[int] = None
        if session.dynamic_msg_size and (session.ack_count % self.dynamic_step == 0):
            new_size = self._next_dynamic_size(session)
            if new_size != session.max_msg_size:
                session.max_msg_size = new_size
                updated_max = new_size
                self._log(f"Dynamic Message Size updated to {new_size} bytes in ACK {session.highest_contiguous_seq}")

        ack_pkt = make_packet(
            MSG_ACK,
            seq=0,
            ack=session.highest_contiguous_seq,
            max_msg_size=updated_max if updated_max is not None else (session.max_msg_size if session.dynamic_msg_size else None),
            rwnd=session.rwnd,
        )
        self._send(ack_pkt, addr)

    def _handle_fin(self, pkt: dict, addr: ClientAddr) -> None:
        session = self.sessions.get(addr)
        if session is None:
            return

        if not session.completed:
            session.reassembled_bytes = b"".join(session.reassembled_chunks)
            session.completed = True
            session.state = "CLOSED"
            self.last_completed_bytes = session.reassembled_bytes

            if self.output_path is not None:
                self.output_path.parent.mkdir(parents=True, exist_ok=True)
                self.output_path.write_bytes(session.reassembled_bytes)

            expected_bytes = pkt.get("total_bytes", session.total_bytes)
            ok = expected_bytes is None or len(session.reassembled_bytes) == int(expected_bytes)
            self._log(
                f"FIN from {addr}: received {len(session.reassembled_bytes)} bytes "
                f"(expected={expected_bytes}, match={ok}, segs={session.expected_seq}, "
                f"dups={session.duplicate_packets}, ooo={session.out_of_order_packets})"
            )

        fin_ack = make_packet(
            MSG_FIN_ACK,
            seq=int(pkt.get("seq", session.expected_seq)),
            ack=session.highest_contiguous_seq,
            rwnd=session.rwnd,
        )
        self._send(fin_ack, addr)


def main() -> None:
    parser = argparse.ArgumentParser(description="EX3 Reliable UDP Server")
    parser.add_argument("--host", default="127.0.0.1", help="Bind IP address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5555, help="UDP port (default: 5555)")
    parser.add_argument(
        "--max-msg-size",
        type=int,
        default=None,
        help="Optional server cap on maximum_msg_size in bytes",
    )
    parser.add_argument(
        "--rwnd",
        type=int,
        default=MAX_RWND_PACKETS,
        help="Receiver window in packets (capped at 64)",
    )
    parser.add_argument(
        "--dynamic-sizes",
        default="300,150,400,200",
        help="Comma-separated payload sizes to cycle when dynamic message size is active",
    )
    parser.add_argument(
        "--dynamic-step",
        type=int,
        default=5,
        help="Update dynamic max_msg_size every N ACKs (default: 5)",
    )
    parser.add_argument(
        "--output",
        default="received_output.txt",
        help="Path to write the reassembled output file",
    )
    parser.add_argument("--quiet", action="store_true", help="Reduce console output")
    args = parser.parse_args()

    dyn_sizes = [int(x.strip()) for x in args.dynamic_sizes.split(",") if x.strip()]
    server = ReliableUDPServer(
        host=args.host,
        port=args.port,
        max_msg_size=args.max_msg_size,
        rwnd=args.rwnd,
        dynamic_sizes=dyn_sizes,
        dynamic_step=args.dynamic_step,
        output_path=args.output,
        verbose=not args.quiet,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
