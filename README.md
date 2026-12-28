# Mini IDS

A small network intrusion detection system in Python. It watches network traffic, learns what normal bandwidth looks like, and warns about port scans, password guessing, connection floods, ARP spoofing and more.

![Charts of bandwidth and alerts, made from simulated data](docs/dashboard.png)

*Simulated data, made with `python -m benchmarks.demo_logs`.*

## Why I rebuilt it

Version 1 raised **8,193 alerts** on my own computer. When I looked at them, 74% came from one rule that counted normal closed connections as "failed". Most of the rest came from ordinary replies to my browser. An IDS that is always shouting is one nobody listens to.

Version 2 follows the TCP handshake instead of counting packets, so it can tell who opened a connection and whether it really failed.

## Results

Both versions were given the same simulated traffic (`python -m benchmarks.evaluate`):

| | Version 1 | Version 2 |
|---|---|---|
| False alerts on 6 kinds of normal traffic | 456 | 0 |
| Alerts for one 200-port scan | 1,064 | 1 |
| Attacks named correctly | not measured | 8 of 9 |

The missed attack is a very slow scan, which tries one port every 30 seconds. **These numbers come from traffic I simulated, and I built the rules with the same scenarios in mind, so expect real networks to be messier.** Version 1's "failed connection" rule needs a live computer, so it is not in this comparison.

## What it detects

| Rule | Severity | Meaning |
|---|---|---|
| `Port_Scan` | High | One device tries 20+ ports on another within 10 seconds |
| `Slow_Port_Scan` | Medium | The same, spread out: 40+ ports within 10 minutes |
| `Host_Sweep` | High | One device tries the same unusual port on 20+ devices |
| `Possible_Brute_Force` | High | 12+ logins opened to SSH, RDP and similar in a minute |
| `Connection_Burst` | High | 100+ new connections to one service in 10 seconds |
| `ARP_Change` | High | An IP address moves to a different network card |
| `Blocked_IP` | High | Traffic to or from an address on your block list |
| `Repeated_Failed_Connections` | Medium | 15+ refused or unanswered connections in 10 seconds |
| `ICMP_Flood` | Medium | 200+ pings in 10 seconds |
| `Uncommon_Port` | Low | A connection to a port that is not on the common list |
| `Unusual_Upload` / `Unusual_Download` | Low | Bandwidth stays far above the recent normal |

## Setup

Needs Python 3.10 or newer. On Windows, also install [Npcap](https://npcap.com).

```bash
python -m venv .venv
.venv\Scripts\activate        # macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

## Use

```bash
python -m mini_ids monitor                  # watch live traffic (run as Administrator/root)
python -m mini_ids replay capture.pcap      # check a saved capture, no special rights needed
python -m mini_ids dashboard                # live charts
python -m mini_ids insights                 # summary of saved alerts
python -m mini_ids simulate scan            # send safe test traffic to your own computer
```

Add `--help` to any command for its settings. The simulator refuses to run against public addresses. Only monitor networks you own or have permission to test.

## How it works

```text
capture.py   packets -> simple events        engine.py     detection rules
baseline.py  learns normal bandwidth         monitor.py    live loop
storage.py   log files                       dashboard.py  charts
```

- **The engine never reads the clock or the network.** Time comes from the packets, so live traffic, a saved capture and a test all behave the same way.
- **The bandwidth baseline uses the median, not the mean.** A big spike drags the mean up and hides the next spike. The median barely moves.
- **Memory is limited.** Old state is forgotten and log files rotate.

## Limits

- Very slow scans (about one port every 15 seconds or slower) are missed. Watching for longer would use more memory and risk more false alerts.
- It sees only traffic that reaches this computer, and cannot read encrypted content.
- "Brute force" means many logins were opened. It cannot see whether the passwords were wrong.
- A router replacement also triggers `ARP_Change`.

## Tests

```bash
python -m unittest discover -s tests -t .
```

## Credits

Made by Aditya Kumar. Version 2, its tests and its documentation were written with help from an AI assistant (Claude Code).
