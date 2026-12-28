import unittest

from benchmarks.evaluate import run_v2
from benchmarks.traffic import ATTACKS, NORMAL, PC, make, refused, session, tcp, very_slow_scan
from mini_ids.engine import Config, DetectionEngine
from mini_ids.models import ArpEvent, PacketEvent


def run(events, **config):
    engine = DetectionEngine(Config(**config))
    return [a for e in events for a in engine.process(e)]


class Scenarios(unittest.TestCase):
    def test_normal_traffic_raises_no_serious_alerts(self):
        for scenario in NORMAL:
            for seed in range(5):
                with self.subTest(scenario=scenario.__name__, seed=seed):
                    self.assertEqual([str(a) for a in run_v2(make(scenario, seed)) if a.severity != "LOW"], [])

    def test_each_attack_is_named(self):
        for scenario, rule in ATTACKS.items():
            if scenario is very_slow_scan:
                continue
            for seed in range(5):
                with self.subTest(scenario=scenario.__name__, seed=seed):
                    self.assertIn(rule, {a.rule for a in run_v2(make(scenario, seed))})

    def test_very_slow_scan_is_a_known_gap(self):
        self.assertEqual([a for a in run_v2(make(very_slow_scan)) if "Scan" in a.rule], [])


class Rules(unittest.TestCase):
    def test_port_scan_threshold_is_exact(self):
        scan = [tcp(i * 0.01, PC, "192.168.1.20", 40000 + i, i + 1, "S") for i in range(20)]
        self.assertEqual(run(scan[:19]), [])
        self.assertEqual([a.rule for a in run(scan)], ["Port_Scan"])

    def test_slower_scans_use_the_longer_window(self):
        scan = lambda gap: [tcp(i * gap, PC, "192.168.1.20", 40000 + i, i + 1, "S") for i in range(60)]
        self.assertEqual([a.rule for a in run(scan(1))], ["Slow_Port_Scan"])
        self.assertEqual(run(scan(30)), [])

    def test_retransmitted_syn_is_one_attempt(self):
        same = [tcp(i * 0.01, PC, "192.168.1.20", 40000, 443, "S") for i in range(300)]
        self.assertEqual(run(same), [])

    def test_reset_after_a_finished_handshake_is_not_a_failure(self):
        events = [e for i in range(30) for e in session(i * 0.3, PC, "203.0.113.5", 50000 + i, 443)]
        self.assertEqual(run(events), [])

    def test_refused_connections_alert(self):
        events = [e for i in range(15) for e in refused(i * 0.1, PC, "192.168.1.20", 50000 + i, 9999)]
        self.assertEqual([a.rule for a in run(events)], ["Repeated_Failed_Connections"])

    def test_unanswered_connections_count_as_failures(self):
        engine = DetectionEngine()
        for i in range(15):
            engine.process(tcp(0, PC, "192.168.1.20", 50000 + i, 9999, "S"))
        self.assertEqual(engine.tick(4), [])
        self.assertEqual([a.rule for a in engine.tick(6)], ["Repeated_Failed_Connections"])

    def test_blocked_ip_works_in_both_directions(self):
        for src, dst in ((PC, "203.0.113.9"), ("203.0.113.9", PC)):
            alerts = run([PacketEvent(0, src, dst, "UDP", 1, 2)], blocked_ips={"203.0.113.9"})
            self.assertEqual([a.rule for a in alerts], ["Blocked_IP"])

    def test_same_mac_again_is_not_arp_spoofing(self):
        self.assertEqual(run([ArpEvent(t, "192.168.1.1", "02:00:00:00:00:01") for t in range(5)]), [])

    def test_cooldown_hides_repeats_then_allows_them(self):
        event = lambda t: PacketEvent(t, PC, "203.0.113.9", "UDP", 1, 2)
        self.assertEqual(len(run([event(0), event(30)], blocked_ips={"203.0.113.9"})), 1)
        self.assertEqual(len(run([event(0), event(61)], blocked_ips={"203.0.113.9"})), 2)

    def test_old_state_is_forgotten(self):
        engine = DetectionEngine()
        for i in range(500):
            engine.process(tcp(0, f"10.0.{i // 250}.{i % 250}", "192.168.1.20", 5000, 443, "S"))
        engine.tick(10)  # expires the handshakes and records them as failures
        engine.tick(200)
        engine.tick(700)
        self.assertEqual(engine.pending, {})
        self.assertEqual(engine.ports_seen, {})
        for window in (engine.ports_tried, engine.connections, engine.failures):
            self.assertEqual(dict(window.items), {})
