"""Command line: python -m mini_ids <command>"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from mini_ids.engine import Config, DetectionEngine
from mini_ids.storage import LogStore, load_alerts


def _ports(text: str) -> set[int]:
    try:
        ports = {int(p) for p in text.split(",") if p.strip()}
    except ValueError:
        raise argparse.ArgumentTypeError("ports must be numbers separated by commas") from None
    if any(not 0 < p < 65536 for p in ports):
        raise argparse.ArgumentTypeError("ports must be between 1 and 65535")
    return ports


def _ips(text: str) -> set[str]:
    return {ip.strip() for ip in text.split(",") if ip.strip()}


def build_parser() -> argparse.ArgumentParser:
    defaults = Config()
    parser = argparse.ArgumentParser(prog="mini_ids", description="A small network intrusion detection system")
    commands = parser.add_subparsers(dest="command", required=True)

    rules = argparse.ArgumentParser(add_help=False)
    rules.add_argument("--window-seconds", type=float, default=defaults.window_seconds)
    rules.add_argument("--port-scan-ports", type=int, default=defaults.port_scan_ports)
    rules.add_argument("--connection-burst", type=int, default=defaults.connection_burst)
    rules.add_argument("--cooldown-seconds", type=float, default=defaults.cooldown_seconds)
    rules.add_argument("--common-ports", type=_ports, default=defaults.common_ports, help="for example 53,80,443")
    rules.add_argument("--blocked-ips", type=_ips, default=set(), help="IP addresses separated by commas")

    logs = argparse.ArgumentParser(add_help=False)
    logs.add_argument("--logs", type=Path, default=Path("logs"), help="folder for log files")

    monitor = commands.add_parser("monitor", parents=[rules, logs], help="watch live traffic")
    monitor.add_argument("--iface", help="network interface (default: chosen by Scapy)")
    replay = commands.add_parser("replay", parents=[rules], help="check a saved .pcap file")
    replay.add_argument("pcap", type=Path)
    commands.add_parser("insights", parents=[logs], help="summarise saved alerts")
    dashboard = commands.add_parser("dashboard", parents=[logs], help="show live charts")
    dashboard.add_argument("--save", type=Path, help="save one image instead of opening a window")
    simulate = commands.add_parser("simulate", help="send safe test traffic to your own machine")
    simulate.add_argument("mode", choices=["scan", "burst", "failed"])
    simulate.add_argument("--target", default="127.0.0.1")
    simulate.add_argument("--port", type=int, default=65000)
    return parser


def _config(args: argparse.Namespace) -> Config:
    return Config(
        window_seconds=args.window_seconds,
        port_scan_ports=args.port_scan_ports,
        connection_burst=args.connection_burst,
        cooldown_seconds=args.cooldown_seconds,
        common_ports=args.common_ports,
        blocked_ips=args.blocked_ips,
    )


def replay(path: Path, config: Config) -> list:
    from mini_ids.capture import read_pcap

    engine = DetectionEngine(config)
    alerts = []
    now = None
    for event in read_pcap(path):
        if now is None or event.ts - now >= 1:
            now = event.ts
            alerts += engine.tick(now)
        alerts += engine.process(event)
    if now is not None:
        alerts += engine.tick(now + config.syn_timeout + 1)
    return alerts


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "monitor":
            from mini_ids.monitor import Monitor

            Monitor(DetectionEngine(_config(args)), LogStore(args.logs), args.iface).run()
        elif args.command == "replay":
            alerts = replay(args.pcap, _config(args))
            for alert in alerts:
                print(alert)
            print(f"{len(alerts)} alerts")
        elif args.command == "insights":
            from mini_ids.insights import summarise

            print(json.dumps(summarise(load_alerts(args.logs / "alerts.jsonl")), indent=2))
        elif args.command == "dashboard":
            from mini_ids.dashboard import show

            show(args.logs, args.save)
        elif args.command == "simulate":
            from mini_ids.simulate import simulate

            simulate(args.mode, args.target, args.port)
    except (OSError, RuntimeError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    return 0
