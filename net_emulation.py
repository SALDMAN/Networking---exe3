"""Sender-side network emulation (loss, delay + jitter, bottleneck queue) and JSONL logging."""

from __future__ import annotations

import heapq
import json
import random
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Set, Tuple


class EventLogger:
    """Thread-safe JSONL event logger for client transfers."""

    def __init__(self, log_path: Optional[str | Path] = None) -> None:
        self.log_path: Optional[Path] = Path(log_path) if log_path else None
        self._lock = threading.Lock()
        self.events: list[Dict[str, Any]] = []
        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            # Truncate existing file on new run
            self.log_path.write_text("", encoding="utf-8")

    def log(self, record: Dict[str, Any]) -> None:
        entry = dict(record)
        if "ts" not in entry:
            entry["ts"] = time.time()
        with self._lock:
            self.events.append(entry)
            if self.log_path is not None:
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, separators=(",", ":")) + "\n")


class SenderNetworkEmulator:
    """Emulates packet loss, propagation delay + jitter, and queuing before socket.sendto().

    Dropping packets BEFORE sendto() guarantees that dropped packets do NOT appear in
    PCAP captures while being recorded as DROPPED in the log, keeping both sources consistent.
    """

    def __init__(
        self,
        sock: socket.socket,
        dest: Tuple[str, int],
        loss_prob: float = 0.0,
        delay_ms: float = 0.0,
        jitter_ms: float = 10.0,
        seed: Optional[int] = None,
        drop_seqs: Iterable[int] = (),
        serialization_ms: float = 2.0,
        logger: Optional[EventLogger] = None,
    ) -> None:
        self.sock = sock
        self.dest = dest
        self.loss_prob = max(0.0, min(1.0, float(loss_prob)))
        self.delay_ms = max(0.0, float(delay_ms))
        self.jitter_ms = max(0.0, float(jitter_ms))
        self.serialization_ms = max(0.0, float(serialization_ms)) if self.delay_ms > 0 else 0.0
        self.rng = random.Random(seed)
        self.drop_seqs_once: Set[int] = set(int(s) for s in drop_seqs)
        self.logger = logger

        self.dropped_count: int = 0
        self.sent_count: int = 0

        self._queue: list[Tuple[float, int, bytes]] = []
        self._counter = 0
        self._last_tx_end = 0.0
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._closed = False
        self._worker = threading.Thread(target=self._run_worker, daemon=True)
        self._worker.start()

    def _run_worker(self) -> None:
        while True:
            with self._cond:
                while not self._queue and not self._closed:
                    self._cond.wait(timeout=0.05)
                if self._closed and not self._queue:
                    return
                if not self._queue:
                    continue
                deliver_at, _, raw = self._queue[0]
                wait_s = deliver_at - time.monotonic()
                if wait_s > 0:
                    self._cond.wait(timeout=wait_s)
                    continue
                heapq.heappop(self._queue)
            try:
                self.sock.sendto(raw, self.dest)
            except OSError:
                return

    def send_control(self, raw: bytes) -> None:
        """Send control packets (SYN, ACK, FIN) directly without DATA loss emulation."""
        self.sock.sendto(raw, self.dest)

    def send_data(self, seq: int, raw: bytes) -> bool:
        """Apply sender-side loss and delay emulation to a DATA packet.

        Returns True if the packet was scheduled/sent, or False if it was DROPPED.
        """
        now_wall = time.time()

        # 1. Controlled deterministic loss (drops each listed seq once)
        if seq in self.drop_seqs_once:
            self.drop_seqs_once.remove(seq)
            self.dropped_count += 1
            if self.logger is not None:
                self.logger.log(
                    {
                        "event_type": "DROPPED",
                        "ts": now_wall,
                        "seq": int(seq),
                        "reason": "controlled_drop",
                    }
                )
            return False

        # 2. Probabilistic sender-side loss before send()
        if self.loss_prob > 0.0 and self.rng.random() < self.loss_prob:
            self.dropped_count += 1
            if self.logger is not None:
                self.logger.log(
                    {
                        "event_type": "DROPPED",
                        "ts": now_wall,
                        "seq": int(seq),
                        "reason": "random_loss",
                    }
                )
            return False

        self.sent_count += 1

        # 3. Fast path when no delay emulation is configured
        if self.delay_ms <= 0.0 and self.jitter_ms <= 0.0:
            self.sock.sendto(raw, self.dest)
            return True

        # 4. Propagation delay + jitter + virtual bottleneck serialization queue
        jitter = self.rng.uniform(-self.jitter_ms, self.jitter_ms) if self.jitter_ms > 0 else 0.0
        prop_s = max(0.0, (self.delay_ms + jitter) / 1000.0)
        ser_s = self.serialization_ms / 1000.0

        now_mono = time.monotonic()
        with self._cond:
            tx_start = max(now_mono, self._last_tx_end)
            self._last_tx_end = tx_start + ser_s
            deliver_at = self._last_tx_end + prop_s
            self._counter += 1
            heapq.heappush(self._queue, (deliver_at, self._counter, raw))
            self._cond.notify()
        return True

    def close(self, flush: bool = True) -> None:
        with self._cond:
            if not flush:
                self._queue.clear()
            self._closed = True
            self._cond.notify_all()
        self._worker.join(timeout=2.0)
