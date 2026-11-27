"""Unit tests for R4 (combined_rule.py) and the R1-R4 pipeline."""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from combined_rule import CombinedDetector
from pipeline import run_rules
from sim_scenarios import BASELINE, build


def alert(rule, t, mac="BB:BB:BB:BB:BB:02", ip="192.168.10.1"):
    return {"rule": rule, "timestamp": t, "src_mac": mac, "src_ip": ip}


class CombinedRuleTests(unittest.TestCase):
    def test_no_alerts_gives_nothing(self):
        self.assertEqual(CombinedDetector().process_alerts([]), [])

    def test_single_rule_never_triggers_r4(self):
        d = CombinedDetector()
        self.assertEqual(d.process_alerts([alert("R1", t) for t in range(20)]), [])

    def test_two_different_rules_trigger(self):
        out = CombinedDetector(window=5).process_alerts([alert("R1", 0), alert("R2", 1)])
        self.assertEqual(len(out), 1)
        a = out[0]
        self.assertEqual((a["rule"], a["rules"], a["timestamp"]), ("R4", ["R1", "R2"], 1.0))
        self.assertEqual(a["first_rule_timestamp"], 0.0)

    def test_different_sources_are_not_combined(self):
        out = CombinedDetector().process_alerts(
            [alert("R1", 0, mac="AA:00:00:00:00:01"), alert("R2", 1, mac="AA:00:00:00:00:02")])
        self.assertEqual(out, [])

    def test_mac_case_insensitive(self):
        out = CombinedDetector().process_alerts(
            [alert("R1", 0, mac="bb:bb:bb:bb:bb:02"), alert("R3", 1, mac="BB:BB:BB:BB:BB:02")])
        self.assertEqual(len(out), 1)

    def test_outside_window_no_alert(self):
        self.assertEqual(CombinedDetector(window=5).process_alerts(
            [alert("R1", 0), alert("R2", 6)]), [])

    def test_window_edge_is_exclusive(self):
        self.assertEqual(CombinedDetector(window=5).process_alerts(
            [alert("R1", 0), alert("R2", 5)]), [])               # exactly 5 s old: expired
        self.assertEqual(len(CombinedDetector(window=5).process_alerts(
            [alert("R1", 0), alert("R2", 4.999)])), 1)

    def test_same_rule_repeated_is_not_two_rules(self):
        self.assertEqual(CombinedDetector().process_alerts(
            [alert("R2", 0), alert("R2", 1), alert("R2", 2)]), [])

    def test_one_alert_per_episode(self):
        alerts = [alert("R1", 0), alert("R2", 0.5)] + [alert("R1", 1 + i * 0.5) for i in range(8)]
        self.assertEqual(len(CombinedDetector(window=5).process_alerts(alerts)), 1)

    def test_new_episode_after_silence(self):
        out = CombinedDetector(window=5).process_alerts(
            [alert("R1", 0), alert("R2", 1), alert("R1", 100), alert("R3", 101)])
        self.assertEqual(len(out), 2)

    def test_min_rules_three(self):
        d = CombinedDetector(min_rules=3)
        self.assertEqual(d.process_alerts([alert("R1", 0), alert("R2", 1)]), [])
        out = d.process_alerts([alert("R3", 2)])
        self.assertEqual(out[0]["rules"], ["R1", "R2", "R3"])

    def test_context_src_ip(self):
        d = CombinedDetector(context="src_ip")
        out = d.process_alerts([alert("R1", 0, mac="AA:00:00:00:00:01"),
                                alert("R2", 1, mac="AA:00:00:00:00:02")])
        self.assertEqual(len(out), 1)

    def test_pair_counts(self):
        d = CombinedDetector(window=5)
        d.process_alerts([alert("R1", 0), alert("R2", 1), alert("R3", 2)])
        self.assertEqual(d.cofire_summary()["pairs"], {"R1+R2": 1, "R1+R3": 1, "R2+R3": 1})
        self.assertEqual(d.cofire_summary()["rule_alerts"], {"R1": 1, "R2": 1, "R3": 1})

    def test_pair_counted_once_per_stretch_then_again(self):
        d = CombinedDetector(window=5)
        d.process_alerts([alert("R1", 0), alert("R2", 1), alert("R1", 2), alert("R2", 3),
                          alert("R1", 50), alert("R2", 51)])
        self.assertEqual(d.cofire_summary()["pairs"]["R1+R2"], 2)

    def test_pair_counted_even_when_r4_needs_three(self):
        d = CombinedDetector(min_rules=3)
        d.process_alerts([alert("R1", 0), alert("R2", 1)])
        self.assertEqual(d.cofire_summary()["pairs"]["R1+R2"], 1)

    def test_batch_is_sorted(self):
        self.assertEqual(len(CombinedDetector().process_alerts([alert("R2", 1), alert("R1", 0)])), 1)

    def test_single_out_of_order_raises(self):
        d = CombinedDetector()
        d.process_alert(alert("R1", 5))
        with self.assertRaises(ValueError):
            d.process_alert(alert("R2", 4))

    def test_invalid_input_raises(self):
        d = CombinedDetector()
        for bad in (None, "x", {"rule": "R1", "timestamp": 1},
                    {"rule": "R9", "timestamp": 1, "src_mac": "A"},
                    {"rule": "R1", "timestamp": "abc", "src_mac": "A"},
                    {"rule": "R1", "timestamp": 1, "src_mac": "  "}):
            with self.assertRaises(ValueError):
                d.process_alert(bad)

    def test_invalid_settings_raise(self):
        for kwargs in ({"window": 0}, {"window": -1}, {"window": True}, {"min_rules": 1},
                       {"min_rules": 4}, {"min_rules": 2.0}, {"context": "dst_ip"}):
            with self.assertRaises(ValueError):
                CombinedDetector(**kwargs)


class PipelineTests(unittest.TestCase):
    """End-to-end on SIMULATED scenarios; guards the headline behaviours."""

    def run_sc(self, sid, n, t, exempt):
        packets, _ = build(sid, 1)
        return run_rules(packets, BASELINE, n, t, exempt)

    def test_benign_ordinary_is_quiet(self):
        r = self.run_sc("B1", 5, 5, False)
        self.assertEqual([len(r[k]) for k in ("R1", "R2", "R3", "R4")], [0, 0, 0, 0])

    def test_gratuitous_reply_flagged_by_r2_basic_not_exempt(self):
        self.assertEqual(len(self.run_sc("B2", 5, 5, False)["R2"]), 1)
        self.assertEqual(len(self.run_sc("B2", 5, 5, True)["R2"]), 0)
        self.assertEqual(len(self.run_sc("B2", 5, 5, False)["R4"]), 0)   # single rule only

    def test_legit_mac_change_is_r4_false_alarm_with_r2_basic_only(self):
        self.assertEqual(len(self.run_sc("B3", 5, 5, False)["R4"]), 1)
        self.assertEqual(len(self.run_sc("B3", 5, 5, True)["R4"]), 0)

    def test_slow_flood_needs_a_long_enough_r3_window(self):
        self.assertEqual(len(self.run_sc("A2", 5, 2, False)["R3"]), 0)   # E3 misses R3
        self.assertEqual(len(self.run_sc("A2", 5, 5, False)["R3"]), 1)   # E4 sees it
        self.assertEqual(len(self.run_sc("A2", 5, 2, False)["R4"]), 1)   # R4 still fires (R1+R2)

    def test_burst_triggers_all_three_and_r4(self):
        r = self.run_sc("A3", 5, 2, False)
        self.assertEqual([len(r[k]) > 0 for k in ("R1", "R2", "R3", "R4")], [True] * 4)
        self.assertEqual(r["cofire"]["pairs"], {"R1+R2": 1, "R1+R3": 1, "R2+R3": 1})


if __name__ == "__main__":
    unittest.main()
