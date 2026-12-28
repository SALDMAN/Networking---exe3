# Assignment 3 — Reliable Transport Layer Protocol over UDP (`EX3-RUDP`) & Dashboard v3

This project implements a TCP-inspired reliable transport protocol over **UDP** in Python, including:
- **3-Way Handshake** (`SYN` → `SYN_ACK` → `ACK`) with handshake timeout/retransmission
- **Segmentation & Reassembly** with 0-based `Sequence Number` and exact byte-for-byte verification
- **Maximum Message Size** negotiation + **Dynamic Message Size** updates in `ACK` packets
- **Sliding Window & Cumulative ACKs** (out-of-order buffering, duplicate packet / duplicate ACK / old ACK handling)
- **Timeout & Retransmission** with single timer on the oldest unacknowledged packet + Fast Retransmit on 3 duplicate ACKs
- **Sender-Side Network Emulation** (`loss_prob`, `delay_ms` + ±10ms jitter, bottleneck serialization queue, deterministic `seed`) and structured `.jsonl` logging
- **Congestion Control:** **CUBIC** and **Compound TCP (Bonus)** with automated comparison script & graphs
- **Dashboard v3 (`Wireshark Analyzer v3`):** extends Dashboard v2 with message-level PCAP reconstruction, Log correlation, anomaly flags, automated `PASS / WARNING / FAIL` checks, and Congestion Control comparison charts

---

## Project Structure

| File | Description |
|------|-------------|
| `protocol.md` | Full specification of the `EX3-RUDP` JSON-over-UDP packet format and `.jsonl` log schema |
| `protocol.py` | Packet builder/encoder/decoder and input config file parser (`RunConfig`) |
| `congestion.py` | `FixedWindowController` (`none`), `CubicController` (`cubic`), and `CompoundTcpController` (`compound` bonus) |
| `net_emulation.py` | Sender-side loss/delay/jitter/queue emulator (before `sendto()`) and thread-safe `EventLogger` |
| `server.py` | Reliable UDP server (handshake, out-of-order buffering, cumulative ACKs, dynamic size, file reassembly) |
| `client.py` | Reliable UDP client supporting config files (`--config`), interactive prompts (`--interactive`), and CLI flags |
| `compare_cc.py` | Runs CUBIC and Compound TCP under identical conditions and outputs comparison metrics + graphs |
| `config.txt` | Sample input configuration file matching the assignment format |
| `input.txt` | Sample test payload file |
| `app.py` | Streamlit entrypoint for **Wireshark Analyzer v3** |
| `v3_analyzer.py` | EX3 PCAP decoder, Log correlator, anomaly detector, and automated `PASS / WARNING / FAIL` verification engine |
| `ui_v3.py` | Dashboard v3 Streamlit tab (checks, message timeline, sequence plot, CUBIC/Compound charts) |
| `flow_analyzer.py`, `ui_v1.py`, `ui_v2.py`, `ai_assistant.py` | Preserved Dashboard v1/v2 modules |
| `tests/test_ex3.py` | Unit and integration test suite |

---

## Setup

```bash
pip install -r requirements.txt
```

---

## Running the Scenarios (for Wireshark PCAP Captures)

Before each scenario, start Wireshark on the **Adapter for loopback traffic capture** (`Npcap Loopback Adapter` on Windows) with display filter `udp.port == 5555`.

### Start the Server (Terminal 1)
```bash
python server.py --host 127.0.0.1 --port 5555 --output received_output.txt
```

### Scenario 1: Normal Transfer (No Intentional Loss)
```bash
python client.py --config config.txt --cc none --loss-prob 0 --delay-ms 0 --log logs/normal.jsonl
```

### Scenario 2: Controlled Loss → Timeout / Retransmission
```bash
python client.py --config config.txt --cc none --loss-prob 0 --delay-ms 10 --timeout 0.4 --drop-seqs 2,5 --log logs/controlled_loss.jsonl
```

### Scenario 3: Small `maximum_msg_size` & Small `window_size` (Recommended)
```bash
python client.py --message input.txt --max-msg-size 40 --window-size 2 --cc none --loss-prob 0 --delay-ms 0 --log logs/small_window.jsonl
```

### Scenario 4: CUBIC Congestion Control
```bash
python client.py --config config.txt --cc cubic --max-msg-size 120 --timeout 0.5 --loss-prob 0.04 --delay-ms 30 --seed 42 --log logs/cubic.jsonl
```

### Scenario 5: Compound TCP Congestion Control (Bonus — Identical Conditions to CUBIC)
```bash
python client.py --config config.txt --cc compound --max-msg-size 120 --timeout 0.5 --loss-prob 0.04 --delay-ms 30 --seed 42 --log logs/compound.jsonl
```

### Interactive User Input Mode
```bash
python client.py --interactive
```

### Automated CUBIC vs. Compound TCP Comparison & Graphs
```bash
python compare_cc.py --message input.txt --max-msg-size 120 --loss-prob 0.05 --delay-ms 30 --seed 42
```
Saves logs to `logs/compare_cubic.jsonl` and `logs/compare_compound.jsonl`, and graphs to `graphs/cubic_vs_compound.html` (and `.png` if `matplotlib` is installed).

---

## Running Dashboard v3

```bash
py -m streamlit run app.py
```

1. Upload any `.pcap` or `.pcapng` capture.
2. Open the **Transport Protocol & Verification (V3)** tab.
3. Optionally upload the matching client `.jsonl` log (and a second `.jsonl` log to compare CUBIC vs. Compound TCP side by side).

---

## Running Tests

```bash
py -m pytest tests/test_ex3.py -v
```
