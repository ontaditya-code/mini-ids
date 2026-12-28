import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6, wrpcap  # type: ignore

from mini_ids.baseline import BandwidthBaseline
from mini_ids.capture import read_pcap, to_event
from mini_ids.cli import main
from mini_ids.insights import summarise
from mini_ids.models import Alert, ArpEvent
from mini_ids.simulate import check_target
from mini_ids.storage import LogStore, load_alerts


class Baseline(unittest.TestCase):
    def test_no_alert_while_learning(self):
        b = BandwidthBaseline()
        self.assertFalse(any(b.update(50_000_000)[1] for _ in range(20)))

    def test_only_sustained_high_use_alerts_once(self):
        b = BandwidthBaseline()
        for _ in range(60):
            b.update(100_000)
        self.assertEqual([b.update(9_000_000)[1] for _ in range(5)], [False, False, True, False, False])

    def test_single_spike_and_small_changes_are_ignored(self):
        b = BandwidthBaseline()
        for _ in range(60):
            b.update(1_000)
        self.assertFalse(b.update(9_000_000)[1])
        self.assertFalse(any(b.update(200_000)[1] for _ in range(10)))


class Capture(unittest.TestCase):
    def test_reads_every_packet_type(self):
        tcp = to_event(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=80, flags="SA"))
        self.assertEqual((tcp.src_port, tcp.dst_port, tcp.accepts_connection), (1234, 80, True))
        self.assertEqual(to_event(IPv6(src="fe80::1", dst="fe80::2") / UDP(sport=1, dport=53)).dst_port, 53)
        self.assertTrue(to_event(IP() / ICMP(type=8)).echo_request)
        self.assertFalse(to_event(IP() / ICMP(type=0)).echo_request)
        self.assertIsInstance(to_event(Ether() / ARP(psrc="10.0.0.1", hwsrc="02:00:00:00:00:01")), ArpEvent)
        self.assertIsNone(to_event(Ether() / ARP(psrc="0.0.0.0")))
        self.assertIsNone(to_event(Ether()))

    def test_pcap_replay_finds_a_scan(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "scan.pcap"
            packets = [Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=4000 + p, dport=p, flags="S") for p in range(1, 41)]
            for i, p in enumerate(packets):
                p.time = 1000 + i * 0.05
            wrpcap(str(path), packets)
            self.assertEqual(len(list(read_pcap(path))), 40)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(main(["replay", str(path)]), 0)
            self.assertIn("Port_Scan", out.getvalue())

    def test_missing_pcap_is_a_clean_error(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(main(["replay", "does-not-exist.pcap"]), 1)
        self.assertIn("Error:", err.getvalue())


class Storage(unittest.TestCase):
    def test_round_trip_skips_broken_lines_and_rotates(self):
        with tempfile.TemporaryDirectory() as folder:
            store = LogStore(Path(folder), max_bytes=300)
            alert = Alert(0, "HIGH", "Port_Scan", "10.0.0.1", "10.0.0.2", -1, "TCP", "test")
            store.save_alert(alert)
            with store.alerts_path.open("a", encoding="utf-8") as f:
                f.write('{"cut off\n')
            self.assertEqual([r["ts"] for r in load_alerts(store.alerts_path)], ["1970-01-01T00:00:00+00:00"])
            for _ in range(5):
                store.save_alert(alert)
            self.assertTrue((Path(folder) / "alerts.jsonl.1").exists())


class Other(unittest.TestCase):
    def test_insights_rank_serious_sources_first(self):
        alerts = [{"src_ip": "a", "severity": "LOW", "rule": "Uncommon_Port"}] * 15
        alerts += [{"src_ip": "b", "severity": "HIGH", "rule": "Port_Scan"}]
        result = summarise(alerts * 2)
        self.assertEqual(result["sources_to_check"][0]["ip"], "b")
        self.assertIn("Uncommon_Port", result["notes"][0])
        self.assertEqual(summarise([])["total"], 0)

    def test_simulator_refuses_public_addresses(self):
        self.assertEqual(check_target("127.0.0.1"), "127.0.0.1")
        with mock.patch("socket.gethostbyname", return_value="8.8.8.8"), self.assertRaises(ValueError):
            check_target("example.com")
