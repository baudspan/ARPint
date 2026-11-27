"""
test_detection.py - unit tests for R3 (run with: python -m unittest -v).

Each test builds packets, runs the detector and checks the alerts.
Default settings in most tests: threshold = 10, time window = 5 seconds.
"""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from detection_rules import ReplyFrequencyDetector
from sample_data import NORMAL_TRAFFIC, ABNORMAL_ONE_MAC

MAC_A = "AA:11:22:33:44:55"
MAC_B = "BB:11:22:33:44:55"


def make_packet(timestamp, mac=MAC_A, ip="192.168.1.10", opcode=2):
    return {"timestamp": timestamp, "src_ip": ip, "src_mac": mac,
            "dst_ip": "192.168.1.20", "dst_mac": "BB:11:22:33:44:55", "opcode": opcode}


def burst(start, count, interval, **kwargs):
    return [make_packet(start + i * interval, **kwargs) for i in range(count)]


def detector(threshold=10, window=5):
    return ReplyFrequencyDetector(threshold=threshold, time_window=window)


class TestR3(unittest.TestCase):

    # 1
    def test_01_normal_frequency_no_alert(self):
        self.assertEqual(detector().process_packets(NORMAL_TRAFFIC), [])

    # 2
    def test_02_high_frequency_one_mac_alerts(self):
        alerts = detector().process_packets(burst(1000.0, 10, 0.5))  # 10 replies in 4.5 s
        self.assertEqual(len(alerts), 1)
        a = alerts[0]
        self.assertEqual(a["rule"], "R3")
        self.assertEqual(a["status"], "SUSPICIOUS")
        self.assertEqual(a["src_mac"], MAC_A)
        self.assertEqual(a["src_ip"], "192.168.1.10")
        self.assertEqual(a["reply_count"], 10)
        self.assertEqual(a["time_window"], 5)
        self.assertEqual(a["threshold"], 10)
        self.assertEqual(a["timestamp"], 1004.5)
        self.assertEqual(a["message"], "High ARP reply frequency detected")

    # 3
    def test_03_multiple_macs_counted_separately(self):
        # A sends 10 replies, B sends 5: only A reaches the threshold.
        packets = burst(1000.0, 10, 0.5, mac=MAC_A) + burst(1000.25, 5, 1.0, mac=MAC_B)
        alerts = detector().process_packets(packets)
        self.assertEqual([a["src_mac"] for a in alerts], [MAC_A])

    def test_03b_replies_from_different_macs_not_combined(self):
        # 6 + 6 = 12 replies in total, but only 6 per MAC: no alert.
        packets = burst(1000.0, 6, 0.5, mac=MAC_A) + burst(1000.25, 6, 0.5, mac=MAC_B)
        self.assertEqual(detector().process_packets(packets), [])

    # 4
    def test_04_requests_are_ignored(self):
        self.assertEqual(detector().process_packets(burst(1000.0, 30, 0.1, opcode=1)), [])

    def test_04b_requests_not_added_to_reply_count(self):
        # 9 replies + 20 requests from the same MAC: the 9 replies stay below 10.
        packets = burst(1000.0, 9, 0.5) + burst(1000.1, 20, 0.2, opcode=1)
        self.assertEqual(detector().process_packets(packets), [])

    # 5
    def test_05_replies_outside_window_not_counted(self):
        # 10 replies, one per second: at most 5 fit in any 5-second window.
        self.assertEqual(detector().process_packets(burst(1000.0, 10, 1.0)), [])

    def test_05b_window_boundary_is_exclusive(self):
        # threshold 3, window 5: the reply at 100.0 is exactly 5 s old at 105.0 -> NOT counted.
        packets = [make_packet(100.0), make_packet(102.0), make_packet(105.0)]
        self.assertEqual(detector(3, 5).process_packets(packets), [])

    def test_05c_just_inside_window_is_counted(self):
        packets = [make_packet(100.0), make_packet(102.0), make_packet(104.9)]
        alerts = detector(3, 5).process_packets(packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["reply_count"], 3)

    # 6
    def test_06_count_exactly_equal_to_threshold_alerts(self):
        alerts = detector(5, 5).process_packets(burst(1000.0, 5, 1.0))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["reply_count"], 5)

    def test_06b_one_below_threshold_no_alert(self):
        self.assertEqual(detector(5, 5).process_packets(burst(1000.0, 4, 1.0)), [])

    # 7
    def test_07_count_greater_than_threshold_single_alert(self):
        alerts = detector(5, 5).process_packets(burst(1000.0, 8, 0.5))
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["reply_count"], 5)  # reported when first reached

    # 8
    def test_08_empty_input(self):
        self.assertEqual(detector().process_packets([]), [])

    # 9
    def test_09_invalid_or_missing_fields(self):
        bad_packets = {
            "missing opcode": {"timestamp": 1.0, "src_ip": "1.1.1.1", "src_mac": MAC_A},
            "missing src_mac": {"timestamp": 1.0, "src_ip": "1.1.1.1", "opcode": 2},
            "missing timestamp": {"src_ip": "1.1.1.1", "src_mac": MAC_A, "opcode": 2},
            "missing src_ip": {"timestamp": 1.0, "src_mac": MAC_A, "opcode": 2},
            "None src_mac": make_packet(1.0, mac=None),
            "empty src_mac": make_packet(1.0, mac="  "),
            "text timestamp": make_packet("abc"),
            "text opcode": make_packet(1.0, opcode="reply"),
            "not a dict": "hello",
        }
        for label, packet in bad_packets.items():
            with self.subTest(label):
                with self.assertRaises(ValueError):
                    detector().process_packet(packet)

    def test_09b_invalid_batch_rejected_before_processing(self):
        with self.assertRaises(ValueError):
            detector().process_packets([make_packet(1.0), {"timestamp": 2.0}])

    def test_09c_invalid_settings_rejected(self):
        for threshold, window in [(0, 5), (-1, 5), (2.5, 5), ("10", 5), (10, 0), (10, -3), (10, "5")]:
            with self.subTest(threshold=threshold, window=window):
                with self.assertRaises(ValueError):
                    ReplyFrequencyDetector(threshold, window)

    # 10
    def test_10_out_of_order_batch_is_sorted(self):
        in_order = burst(1000.0, 10, 0.5)
        shuffled = list(reversed(in_order))
        original_copy = list(shuffled)
        self.assertEqual(detector().process_packets(shuffled),
                         detector().process_packets(in_order))
        self.assertEqual(shuffled, original_copy)  # caller's list is not modified

    def test_10b_out_of_order_stream_is_rejected(self):
        d = detector()
        d.process_packet(make_packet(1010.0))
        with self.assertRaises(ValueError):
            d.process_packet(make_packet(1005.0))

    # 11
    def test_11_duplicate_alerts_prevented(self):
        # 30 replies over 7.25 s keep the count >= 10 the whole time: still ONE alert.
        alerts = detector().process_packets(burst(1000.0, 30, 0.25))
        self.assertEqual(len(alerts), 1)

    # 12
    def test_12_new_episode_after_previous_ended(self):
        packets = burst(1000.0, 12, 0.5) + burst(1100.0, 12, 0.5)  # long silence between
        alerts = detector().process_packets(packets)
        self.assertEqual([a["timestamp"] for a in alerts], [1004.5, 1104.5])

    def test_12b_new_episode_when_count_drops_below_threshold(self):
        # The worked timeline from the tutorial (threshold 3, window 5).
        packets = [make_packet(100.0), make_packet(101.0), make_packet(102.0),
                   make_packet(103.0, opcode=1), make_packet(106.0),
                   make_packet(106.5), make_packet(107.0)]
        alerts = detector(3, 5).process_packets(packets)
        self.assertEqual([a["timestamp"] for a in alerts], [102.0, 106.5])

    # extras
    def test_13_mac_case_is_normalised(self):
        packets = burst(1000.0, 5, 0.5, mac=MAC_A.lower()) + burst(1002.5, 5, 0.5, mac=MAC_A)
        alerts = detector().process_packets(packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_mac"], MAC_A)

    def test_14_sample_abnormal_data_alerts_attacker_only(self):
        alerts = detector().process_packets(ABNORMAL_ONE_MAC)
        self.assertEqual([a["src_mac"] for a in alerts], ["EE:11:22:33:44:55"])

    def test_15_peak_counts_track_highest_window_count(self):
        d = detector()
        d.process_packets(burst(1000.0, 7, 0.5) + burst(1000.25, 3, 0.5, mac=MAC_B))
        self.assertEqual(d.peak_counts, {MAC_A: 7, MAC_B: 3})

    def test_16_peak_counts_ignore_requests(self):
        d = detector()
        d.process_packets(burst(1000.0, 5, 0.5, opcode=1))
        self.assertEqual(d.peak_counts, {})


if __name__ == "__main__":
    unittest.main()
