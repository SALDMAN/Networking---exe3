# EX3 Reliable Transport Protocol Specification (`EX3-RUDP`)

This document specifies the application-layer reliable transport protocol implemented over **UDP** for Assignment 3.

## 1. Overview & Design Goals

- **Underlying Transport:** UDP (`AF_INET`, `SOCK_DGRAM`). Each protocol message is encoded as a single UTF-8 JSON object inside one UDP datagram.
- **Connection Establishment:** 3-Way Handshake (`SYN` → `SYN_ACK` → `ACK`) with timeout & retransmission on lost handshake messages.
- **Reliable Ordered Delivery:** 0-based segment sequence numbers (`seq = 0, 1, 2, ...`), receiver-side out-of-order buffering, and cumulative acknowledgments (`ack` = highest contiguous `seq` received).
- **Flow & Payload Size Control:** Negotiated `maximum_msg_size` (bytes of raw payload per `DATA` segment), optional **Dynamic Message Size** updates carried in `ACK` packets, and receiver window `rwnd` capped at 64 packets.
- **Congestion Control:** Pluggable sender-side congestion control supporting:
  - `none` (fixed sliding window of size `window_size`, for baseline & small-window testing)
  - `cubic` (TCP CUBIC with Slow Start and cubic Congestion Avoidance)
  - `compound` (Bonus: Compound TCP combining loss-based `cwnd` and delay-based `dwnd`)
- **Graceful Teardown:** `FIN` → `FIN_ACK` after all data segments have been acknowledged.

---

## 2. Message Format (JSON over UDP)

Every UDP datagram carries a single compact UTF-8 JSON object with a fixed schema:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `proto` | `string` | Yes | Always `"EX3-RUDP"`. Allows Dashboard v3 to unambiguously identify protocol packets in a PCAP/PCAPNG capture. |
| `type` | `string` | Yes | Message type: `"SYN"`, `"SYN_ACK"`, `"ACK"`, `"DATA"`, `"FIN"`, or `"FIN_ACK"`. |
| `seq` | `int` | Yes | Sequence number. For `DATA`, 0-based segment index (`0, 1, 2, ...`). For `SYN`/`SYN_ACK`, `0`. For `FIN`/`FIN_ACK`, equals the total number of `DATA` segments sent. |
| `ack` | `int` | Yes | Cumulative acknowledgment: the highest contiguous `DATA` sequence number received so far. Equals `-1` before segment `0` is received. |
| `payload_len` | `int` | Yes | Exact byte length of the raw payload chunk (`0` for control messages; `<= max_msg_size` for `DATA`). |
| `ts` | `float` | Yes | Sender Unix timestamp (`time.time()`) when the packet was constructed. |
| `payload_b64` | `string` | `DATA` only | Base64-encoded raw payload bytes. Base64 guarantees exact byte-for-byte fidelity for arbitrary UTF-8 (including Hebrew) and binary files even when `max_msg_size` splits a multi-byte character. |
| `max_msg_size` | `int` | `SYN`, `SYN_ACK`, optional `ACK` | Maximum raw payload bytes allowed per `DATA` segment. Proposed in `SYN`, confirmed by the server in `SYN_ACK`, and optionally updated in `ACK` when `dynamic_msg_size` is `true`. |
| `rwnd` | `int` | `SYN_ACK`, `ACK` | Receiver advertised window in packets, capped at `64`. |
| `dynamic_msg_size` | `bool` | `SYN` only | Indicates whether the server may dynamically change `max_msg_size` during the transfer. |
| `total_bytes` | `int` | `SYN`, `FIN` | Total byte length of the file being transferred, used by the server to verify complete reassembly. |

---

## 3. Message Flows & State Rules

### 3.1 Three-Way Handshake
1. **Client → Server (`SYN`):** Sends `type="SYN"`, `seq=0`, `ack=-1`, `max_msg_size`, `dynamic_msg_size`, `total_bytes`. Starts handshake timer.
2. **Server → Client (`SYN_ACK`):** Sets effective `max_msg_size` and `rwnd` (capped at 64), replies with `type="SYN_ACK"`, `seq=0`, `ack=-1`, `max_msg_size`, `rwnd`.
3. **Client → Server (`ACK`):** Replies with `type="ACK"`, `seq=0`, `ack=-1`, and begins sending `DATA` segments.

**Lost Handshake Handling:**
- If `SYN` or `SYN_ACK` is lost, the client's handshake timer expires and it retransmits `SYN` (up to `max_retries`).
- If the server receives a duplicate `SYN`, it re-sends `SYN_ACK`.
- If the client's final handshake `ACK` is lost, the server transitions to `ESTABLISHED` upon receiving `DATA` segment `seq=0` (or retransmits `SYN_ACK` if waiting).

### 3.2 Data Transfer, Sliding Window, and Cumulative ACKs
- The client slices the file into raw byte chunks where each new segment has `len(chunk) <= current_max_msg_size`.
- The number of unacknowledged packets in flight (`next_seq - base`) never exceeds the effective window:
  - Fixed mode (`cc=none`): `effective_wnd = min(window_size, rwnd)`
  - CUBIC (`cc=cubic`): `effective_wnd = max(1, min(int(cwnd), rwnd))`
  - Compound TCP (`cc=compound`): `effective_wnd = max(1, min(int(cwnd + dwnd), rwnd))`
- Immediately upon receiving a `DATA` segment:
  - If `seq == expected_seq`, the server appends it and drains any consecutive buffered out-of-order segments, advancing `highest_contiguous_seq`.
  - If `seq > expected_seq`, the server buffers it (without advancing `highest_contiguous_seq`).
  - If `seq < expected_seq` or already buffered (duplicate), the server ignores the duplicate payload.
  - In **all** cases, the server immediately sends an `ACK` with `ack = highest_contiguous_seq`.
- On the client:
  - **New ACK (`ack >= base`):** Advances `base = ack + 1`, resets duplicate ACK counter, updates congestion control, and moves/restarts the timer for the new oldest unacknowledged packet (or stops it if `base == next_seq`).
  - **Duplicate ACK (`ack == base - 1`):** Increments duplicate ACK counter. On 3 duplicate ACKs, triggers **Fast Retransmit** of segment `base` and notifies the congestion controller of a loss event.
  - **Old ACK (`ack < base - 1`):** Safely ignored.

### 3.3 Dynamic Message Size
- When `dynamic_msg_size` is enabled, the server may include a new `max_msg_size` value inside `ACK` packets.
- The client immediately updates `current_max_msg_size` and guarantees that every subsequent newly-segmented `DATA` packet has `payload_len <= current_max_msg_size`.

### 3.4 Timeout & Retransmission
- The client maintains a single retransmission timer for the oldest unacknowledged segment (`base`).
- When the timer expires:
  1. Logs a `TIMEOUT` event.
  2. Notifies congestion control (`on_timeout`, resetting `cwnd = 1` and `dwnd = 0`).
  3. Retransmits segment `base` and restarts the timer.

### 3.5 Connection Teardown (`FIN` / `FIN_ACK`)
- After all `DATA` segments are acknowledged (`base == total_segments`), the client sends `FIN` (with `seq = total_segments`, `total_bytes`).
- The server verifies that the reassembled byte stream matches `total_bytes`, writes the output file, and replies with `FIN_ACK`.

---

## 4. Event Log Format (`.jsonl`)

Each client run writes a newline-delimited JSON (`.jsonl`) log file containing:
- `RUN_START`: configuration parameters (`cc`, `window_size`, `rwnd`, `max_msg_size`, `timeout`, `loss_prob`, `delay_ms`, `seed`, `dynamic_msg_size`, `file_size`).
- `DROPPED`: sender-side emulated packet drop before `sendto()` (`ts`, `seq`, `reason`).
- `TIMEOUT`: retransmission timer expiration (`ts`, `seq`).
- `RETRANSMIT`: packet retransmission (`ts`, `seq`, `trigger`: `"timeout"` or `"fast_retransmit"`).
- `WINDOW_CHANGE`: every congestion window update (`ts`, `old_wnd`, `new_wnd`, `event`, `seq_or_ack`, plus `cwnd`, `dwnd`, `rtt_ms`, `base_rtt_ms`, `diff` when applicable).
- `RUN_END`: summary statistics (`total_time_s`, `throughput_bps`, `retransmissions`, `timeouts`, `dropped_packets`, `total_segments`).
