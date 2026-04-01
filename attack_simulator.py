#!/usr/bin/env python3
"""Controlled attack simulation for validating Mini IDS detections.

Use only on networks/systems you own or have explicit permission to test.
"""

from __future__ import annotations

import argparse
import random
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from typing import List


def tcp_connect_sweep(target: str, start_port: int, end_port: int, timeout: float) -> None:
    print(f"Running connect sweep against {target}:{start_port}-{end_port}")
    for port in range(start_port, end_port + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((target, port))
        except OSError:
            pass
        finally:
            sock.close()
    print("Connect sweep complete")


def burst_connections(target: str, ports: List[int], workers: int, rounds: int, timeout: float) -> None:
    print(f"Generating connection burst to {target} (rounds={rounds}, workers={workers})")

    def _one_attempt(port: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((target, port))
            sock.sendall(b"GET / HTTP/1.0\r\n\r\n")
        except OSError:
            pass
        finally:
            sock.close()

    for _ in range(rounds):
        chosen = random.choices(ports, k=max(10, workers * 2))
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for port in chosen:
                ex.submit(_one_attempt, port)
        time.sleep(0.1)
    print("Connection burst complete")


def failed_connection_storm(target: str, closed_port: int, attempts: int, timeout: float) -> None:
    print(f"Sending repeated failed connections to {target}:{closed_port}")
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((target, closed_port))
        except OSError:
            pass
        finally:
            sock.close()
    print("Failed-connection storm complete")


def main() -> None:
    parser = argparse.ArgumentParser(description="Attack simulation helper for Mini IDS")
    parser.add_argument("--target", default="127.0.0.1", help="Target host to test")
    parser.add_argument("--mode", choices=["portscan", "flood", "failed"], required=True)
    parser.add_argument("--start-port", type=int, default=1)
    parser.add_argument("--end-port", type=int, default=256)
    parser.add_argument("--timeout", type=float, default=0.05)
    parser.add_argument("--workers", type=int, default=40)
    parser.add_argument("--rounds", type=int, default=40)
    parser.add_argument("--ports", default="22,53,80,443,8080,3306")
    parser.add_argument("--closed-port", type=int, default=65000)
    parser.add_argument("--attempts", type=int, default=300)
    args = parser.parse_args()

    if args.mode == "portscan":
        tcp_connect_sweep(args.target, args.start_port, args.end_port, args.timeout)
    elif args.mode == "flood":
        burst_ports = [int(x.strip()) for x in args.ports.split(",") if x.strip()]
        burst_connections(args.target, burst_ports, args.workers, args.rounds, args.timeout)
    elif args.mode == "failed":
        failed_connection_storm(args.target, args.closed_port, args.attempts, args.timeout)


if __name__ == "__main__":
    main()
