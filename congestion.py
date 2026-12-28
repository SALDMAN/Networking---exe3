"""Congestion Control implementations: Fixed Window, CUBIC, and Compound TCP (Bonus)."""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, Optional

from protocol import MAX_RWND_PACKETS

LogCallback = Callable[[Dict[str, Any]], None]


class BaseCongestionController:
    """Base interface for sender-side congestion control."""

    name: str = "none"

    def __init__(
        self,
        rwnd: int = MAX_RWND_PACKETS,
        log_fn: Optional[LogCallback] = None,
    ) -> None:
        self.rwnd: float = float(min(MAX_RWND_PACKETS, max(1, rwnd)))
        self._log_fn = log_fn

    def effective_window(self) -> int:
        raise NotImplementedError

    def raw_window(self) -> float:
        raise NotImplementedError

    def update_rwnd(self, new_rwnd: int) -> None:
        self.rwnd = float(min(MAX_RWND_PACKETS, max(1, new_rwnd)))

    def on_ack(self, ack_seq: int, rtt_s: Optional[float], now: Optional[float] = None) -> None:
        raise NotImplementedError

    def on_loss(self, seq: int, now: Optional[float] = None) -> None:
        raise NotImplementedError

    def on_timeout(self, seq: int, now: Optional[float] = None) -> None:
        raise NotImplementedError

    def _emit_window_change(
        self,
        ts: float,
        old_wnd: float,
        new_wnd: float,
        event: str,
        seq_or_ack: int,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        if self._log_fn is None:
            return
        record: Dict[str, Any] = {
            "event_type": "WINDOW_CHANGE",
            "ts": float(ts),
            "algo": self.name,
            "old_wnd": round(float(old_wnd), 4),
            "new_wnd": round(float(new_wnd), 4),
            "event": event,
            "seq_or_ack": int(seq_or_ack),
        }
        if extra:
            record.update(extra)
        self._log_fn(record)


class FixedWindowController(BaseCongestionController):
    """Fixed sliding window (no congestion control) for baseline and small-window testing."""

    name = "none"

    def __init__(
        self,
        window_size: int = 4,
        rwnd: int = MAX_RWND_PACKETS,
        log_fn: Optional[LogCallback] = None,
    ) -> None:
        super().__init__(rwnd=rwnd, log_fn=log_fn)
        self.window_size: float = float(max(1, window_size))

    def raw_window(self) -> float:
        return min(self.window_size, self.rwnd)

    def effective_window(self) -> int:
        return max(1, int(self.raw_window()))

    def on_ack(self, ack_seq: int, rtt_s: Optional[float], now: Optional[float] = None) -> None:
        return

    def on_loss(self, seq: int, now: Optional[float] = None) -> None:
        return

    def on_timeout(self, seq: int, now: Optional[float] = None) -> None:
        return


class CubicController(BaseCongestionController):
    """TCP CUBIC congestion control: W(t) = C * (t - K)^3 + Wmax."""

    name = "cubic"

    def __init__(
        self,
        initial_cwnd: float = 2.0,
        ssthresh: float = 64.0,
        c_const: float = 0.4,
        beta: float = 0.7,
        rwnd: int = MAX_RWND_PACKETS,
        log_fn: Optional[LogCallback] = None,
    ) -> None:
        super().__init__(rwnd=rwnd, log_fn=log_fn)
        self.cwnd: float = float(initial_cwnd)
        self.ssthresh: float = float(ssthresh)
        self.w_max: float = float(initial_cwnd)
        self.c_const: float = float(c_const)
        self.beta: float = float(beta)
        self.t_epoch: Optional[float] = None

    def raw_window(self) -> float:
        return min(self.cwnd, self.rwnd)

    def effective_window(self) -> int:
        return max(1, int(self.raw_window()))

    def _compute_k(self) -> float:
        if self.w_max <= 0.0:
            return 0.0
        return float((self.w_max * (1.0 - self.beta) / self.c_const) ** (1.0 / 3.0))

    def _cubic_target(self, t_sec: float) -> float:
        k_val = self._compute_k()
        return self.c_const * ((t_sec - k_val) ** 3) + self.w_max

    def on_ack(self, ack_seq: int, rtt_s: Optional[float], now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        if self.cwnd < self.ssthresh:
            # Slow Start: exponential growth (+1 packet per ACK)
            self.cwnd = min(self.rwnd, self.cwnd + 1.0)
            phase = "SLOW_START"
        else:
            # Congestion Avoidance using CUBIC W(t)
            if self.t_epoch is None:
                self.t_epoch = ts
                self.w_max = self.cwnd
            t_elapsed = max(0.0, ts - self.t_epoch)
            w_target = self._cubic_target(t_elapsed)
            if w_target > self.cwnd:
                step = (w_target - self.cwnd) / max(1.0, self.cwnd)
                self.cwnd = min(self.rwnd, self.cwnd + max(step, 0.05))
            else:
                # Near/below target: gentle TCP-friendly additive nudge
                self.cwnd = min(self.rwnd, self.cwnd + 0.05 / max(1.0, self.cwnd))
            phase = "CONGESTION_AVOIDANCE"

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event=f"ACK({phase})",
            seq_or_ack=ack_seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "w_max": round(self.w_max, 4),
                "ssthresh": round(self.ssthresh, 4),
                "rtt_ms": round(rtt_s * 1000.0, 3) if rtt_s is not None else None,
            },
        )

    def on_loss(self, seq: int, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        self.w_max = self.cwnd
        self.ssthresh = max(2.0, self.beta * self.cwnd)
        self.cwnd = max(1.0, self.beta * self.cwnd)
        self.t_epoch = ts

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event="LOSS_3DUP_ACK",
            seq_or_ack=seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "w_max": round(self.w_max, 4),
                "ssthresh": round(self.ssthresh, 4),
            },
        )

    def on_timeout(self, seq: int, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        self.w_max = self.cwnd
        self.ssthresh = max(2.0, self.beta * self.cwnd)
        self.cwnd = 1.0
        self.t_epoch = ts

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event="TIMEOUT",
            seq_or_ack=seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "w_max": round(self.w_max, 4),
                "ssthresh": round(self.ssthresh, 4),
            },
        )


class CompoundTcpController(BaseCongestionController):
    """Compound TCP (Bonus): combines loss-based cwnd and delay-based dwnd."""

    name = "compound"

    def __init__(
        self,
        initial_cwnd: float = 2.0,
        ssthresh: float = 64.0,
        gamma: float = 2.5,
        alpha: float = 0.25,
        k_exp: float = 0.75,
        zeta: float = 0.5,
        beta: float = 0.5,
        rwnd: int = MAX_RWND_PACKETS,
        log_fn: Optional[LogCallback] = None,
    ) -> None:
        super().__init__(rwnd=rwnd, log_fn=log_fn)
        self.cwnd: float = float(initial_cwnd)
        self.dwnd: float = 0.0
        self.ssthresh: float = float(ssthresh)
        self.gamma: float = float(gamma)
        self.alpha: float = float(alpha)
        self.k_exp: float = float(k_exp)
        self.zeta: float = float(zeta)
        self.beta: float = float(beta)
        self.base_rtt: Optional[float] = None
        self.last_rtt: Optional[float] = None

    def raw_window(self) -> float:
        return min(self.cwnd + self.dwnd, self.rwnd)

    def effective_window(self) -> int:
        return max(1, int(self.raw_window()))

    def on_ack(self, ack_seq: int, rtt_s: Optional[float], now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        # 1. Update loss-based cwnd component
        if self.cwnd < self.ssthresh:
            self.cwnd = min(self.rwnd, self.cwnd + 1.0)
            phase = "SLOW_START"
        else:
            self.cwnd = min(self.rwnd, self.cwnd + 1.0 / max(1.0, self.cwnd))
            phase = "CONGESTION_AVOIDANCE"

        # 2. Update delay-based dwnd component using BaseRTT, RTT, and diff
        diff_val: Optional[float] = None
        delay_action = "NO_RTT"
        if rtt_s is not None and rtt_s > 0.0:
            self.last_rtt = rtt_s
            if self.base_rtt is None or rtt_s < self.base_rtt:
                self.base_rtt = rtt_s

            wnd_total = max(1.0, self.raw_window())
            expected = wnd_total / self.base_rtt
            actual = wnd_total / self.last_rtt
            diff_val = (expected - actual) * self.base_rtt

            if diff_val < self.gamma:
                # Path looks uncongested -> grow dwnd
                inc = max(0.2, self.alpha * (wnd_total ** self.k_exp))
                self.dwnd = min(max(0.0, self.rwnd - self.cwnd), self.dwnd + inc / max(1.0, wnd_total) * 2.0)
                delay_action = "DWND_INC"
            else:
                # Queue buildup detected -> shrink dwnd before packet loss happens
                self.dwnd = max(0.0, self.dwnd - self.zeta * diff_val)
                delay_action = "DWND_DEC"

        # Ensure total window respects rwnd cap
        if self.cwnd + self.dwnd > self.rwnd:
            self.dwnd = max(0.0, self.rwnd - self.cwnd)

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event=f"ACK({phase},{delay_action})",
            seq_or_ack=ack_seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "dwnd": round(self.dwnd, 4),
                "rtt_ms": round(self.last_rtt * 1000.0, 3) if self.last_rtt is not None else None,
                "base_rtt_ms": round(self.base_rtt * 1000.0, 3) if self.base_rtt is not None else None,
                "diff": round(diff_val, 4) if diff_val is not None else None,
            },
        )

    def on_loss(self, seq: int, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        total = self.cwnd + self.dwnd
        self.ssthresh = max(2.0, self.beta * total)
        self.cwnd = max(1.0, self.beta * self.cwnd)
        self.dwnd = max(0.0, self.beta * self.dwnd)

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event="LOSS_3DUP_ACK",
            seq_or_ack=seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "dwnd": round(self.dwnd, 4),
                "rtt_ms": round(self.last_rtt * 1000.0, 3) if self.last_rtt is not None else None,
                "base_rtt_ms": round(self.base_rtt * 1000.0, 3) if self.base_rtt is not None else None,
            },
        )

    def on_timeout(self, seq: int, now: Optional[float] = None) -> None:
        ts = time.time() if now is None else float(now)
        old_wnd = self.raw_window()

        total = self.cwnd + self.dwnd
        self.ssthresh = max(2.0, self.beta * total)
        self.cwnd = 1.0
        self.dwnd = 0.0

        new_wnd = self.raw_window()
        self._emit_window_change(
            ts=ts,
            old_wnd=old_wnd,
            new_wnd=new_wnd,
            event="TIMEOUT",
            seq_or_ack=seq,
            extra={
                "cwnd": round(self.cwnd, 4),
                "dwnd": round(self.dwnd, 4),
                "rtt_ms": round(self.last_rtt * 1000.0, 3) if self.last_rtt is not None else None,
                "base_rtt_ms": round(self.base_rtt * 1000.0, 3) if self.base_rtt is not None else None,
            },
        )


def build_congestion_controller(
    cc_name: str,
    window_size: int = 4,
    rwnd: int = MAX_RWND_PACKETS,
    log_fn: Optional[LogCallback] = None,
) -> BaseCongestionController:
    """Factory creating the selected congestion control algorithm."""
    name = cc_name.strip().lower()
    if name == "none":
        return FixedWindowController(window_size=window_size, rwnd=rwnd, log_fn=log_fn)
    if name == "cubic":
        return CubicController(rwnd=rwnd, log_fn=log_fn)
    if name == "compound":
        return CompoundTcpController(rwnd=rwnd, log_fn=log_fn)
    raise ValueError(f"Unsupported congestion control algorithm: {cc_name}")
