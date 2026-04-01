# Mini IDS (Python)

This project is a mini intrusion detection system (IDS), not just a traffic monitor.

It provides:
- adaptive behavioral baseline (z-score anomaly detection)
- active connection snapshot export
- packet sniffing with layered detection logic
- structured JSONL intelligence logs + standard text logs
- live graph dashboard with suspicious IP/port/rule insights
- attack simulation script to validate detections

## Features

Detection rules currently implemented:
- `Behavioral_Upload_Anomaly` / `Behavioral_Download_Anomaly`: adaptive anomalies based on rolling baseline + z-score
- `Blacklisted_Source_IP`: packet source appears in local blacklist
- `Unknown_Source_IP`: packet source is not in your whitelist (optional)
- `High_Packet_Rate`: too many packets from one source in a short window
- `Uncommon_Destination_Port`: traffic to destination ports outside your baseline set
- `Possible_Port_Scan`: one source touches many unique destination ports in a short window
- `Repeated_Failed_Connections`: repeated suspicious connection states via `psutil`

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Windows note:
- For full packet visibility, install Npcap and run terminal as Administrator.

## Run IDS

```bash
python mini_ids.py
```

Useful options:

```bash
python mini_ids.py --baseline-window 120 --baseline-zscore 2.8 --pps-threshold 80 --window-seconds 15 --allowed-ports 22,53,80,443,3389 --blacklist-ips 203.0.113.12,198.51.100.9
```

Outputs:
- Alerts log: `logs/ids.log`
- Structured alerts: `logs/alerts.jsonl`
- Connections snapshot: `logs/connections_snapshot.csv`
- Throughput metrics: `logs/traffic_metrics.csv`

## Run Dashboard

In a second terminal while IDS is running:

```bash
python dashboard.py
```

This opens a live chart window:
- throughput + behavioral anomaly markers
- top suspicious source IPs
- most targeted destination ports
- recent attack-rule frequency

## Validate It (Attack Simulation)

Run IDS first, then in another terminal:

Port scan simulation:
```bash
python attack_simulator.py --mode portscan --target 127.0.0.1 --start-port 1 --end-port 512
```

Traffic burst simulation:
```bash
python attack_simulator.py --mode flood --target 127.0.0.1 --ports 22,80,443,8080 --workers 40 --rounds 40
```

Repeated failed-connection simulation:
```bash
python attack_simulator.py --mode failed --target 127.0.0.1 --closed-port 65000 --attempts 300
```

## AI-Assisted Insights

Generate insights/recommendations from structured logs:

```bash
python ai_insights.py --alerts-jsonl logs/alerts.jsonl --out logs/insights.json
```

This produces:
- top noisy/suspicious source IPs
- dominant rule patterns
- likely blacklist candidates
- threshold tuning hints

## Project Structure

```text
mini_ids.py         # IDS engine (adaptive + rule-based)
dashboard.py        # live intelligence dashboard
attack_simulator.py # controlled attack simulation
ai_insights.py      # log analysis + recommendations
requirements.txt
logs/               # created at runtime
```

## Detection Rationale

Each alert rule should be mapped to a short analyst explanation in your report/demo:
- Why it is suspicious
- What normal behavior looks like in your environment
- Which threshold was chosen and why

Tune thresholds for your machine/network. Defaults are intentionally conservative for demos.
