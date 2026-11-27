"""
test_pcap_loader.py - tests for pcap_loader.py and for R3 on the real benign captures.

Run all tests with:  python -m unittest -v
"""

import os
import struct
import tempfile
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from detection_rules import ReplyFrequencyDetector
from pcap_loader import load_pcap

DATA_DIR = ROOT / "data" / "captures"
CONFIGS = ((3, 1), (5, 1), (5, 2), (5, 5), (10, 2), (10, 5))


def list_runs(kind):
    return sorted((DATA_DIR / kind).glob("*.pcap"))

MAC_X = bytes.fromhex("080027aabbcc")
MAC_Y = bytes.fromhex("080027112233")
ZERO = bytes(6)
BROADCAST = bytes([0xFF] * 6)


def arp_frame(opcode, eth_src, sha, spa, tha, tpa):
    eth = BROADCAST + eth_src + b"\x08\x06"
    arp = struct.pack(">HHBBH", 1, 0x0800, 6, 4, opcode) + sha + bytes(spa) + tha + bytes(tpa)
    return eth + arp


def pcap_bytes(frames, magic=b"\xd4\xc3\xb2\xa1", endian="<", linktype=1):
    out = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, 65535, linktype)
    for seconds, micro, frame in frames:
        out += struct.pack(endian + "IIII", seconds, micro, len(frame), len(frame)) + frame
    return out


class TestLoader(unittest.TestCase):
    def write(self, content):
        f = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        f.write(content)
        f.close()
        self.addCleanup(os.remove, f.name)
        return f.name

    def test_parses_request_and_reply(self):
        frames = [
            (100, 500000, arp_frame(1, MAC_X, MAC_X, (192, 168, 10, 10), ZERO, (192, 168, 10, 20))),
            (101, 250000, arp_frame(2, MAC_Y, MAC_Y, (192, 168, 10, 20), MAC_X, (192, 168, 10, 10))),
        ]
        packets = load_pcap(self.write(pcap_bytes(frames)))
        self.assertEqual(len(packets), 2)
        self.assertEqual(packets[0]["timestamp"], 100.5)
        self.assertEqual(packets[0]["opcode"], 1)
        self.assertEqual(packets[1]["opcode"], 2)
        self.assertEqual(packets[1]["src_mac"], "08:00:27:11:22:33")
        self.assertEqual(packets[1]["src_ip"], "192.168.10.20")
        self.assertEqual(packets[1]["dst_ip"], "192.168.10.10")
        self.assertEqual(packets[1]["dst_mac"], "08:00:27:AA:BB:CC")

    def test_mac_source_option(self):
        # Ethernet source is all zeros, ARP sender MAC is real (seen in some handoff files).
        frames = [(1, 0, arp_frame(2, ZERO, MAC_X, (10, 0, 0, 1), BROADCAST, (10, 0, 0, 1)))]
        path = self.write(pcap_bytes(frames))
        self.assertEqual(load_pcap(path)[0]["src_mac"], "08:00:27:AA:BB:CC")
        self.assertEqual(load_pcap(path, mac_source="ethernet")[0]["src_mac"], "00:00:00:00:00:00")
        with self.assertRaises(ValueError):
            load_pcap(path, mac_source="other")

    def test_non_arp_frames_are_skipped(self):
        ipv4_frame = BROADCAST + MAC_X + b"\x08\x00" + bytes(40)
        arp = arp_frame(2, MAC_X, MAC_X, (10, 0, 0, 1), ZERO, (10, 0, 0, 2))
        packets = load_pcap(self.write(pcap_bytes([(1, 0, ipv4_frame), (2, 0, arp)])))
        self.assertEqual(len(packets), 1)

    def test_big_endian_pcap(self):
        arp = arp_frame(2, MAC_X, MAC_X, (10, 0, 0, 1), ZERO, (10, 0, 0, 2))
        data = pcap_bytes([(7, 0, arp)], magic=b"\xa1\xb2\xc3\xd4", endian=">")
        self.assertEqual(load_pcap(self.write(data))[0]["timestamp"], 7.0)

    def test_empty_capture_gives_empty_list(self):
        self.assertEqual(load_pcap(self.write(pcap_bytes([]))), [])

    def test_bad_files_rejected(self):
        with self.assertRaises(ValueError):
            load_pcap(self.write(b"short"))
        with self.assertRaises(ValueError):
            load_pcap(self.write(b"\x0a\x0d\x0d\x0a" + bytes(40)))      # pcapng
        with self.assertRaises(ValueError):
            load_pcap(self.write(b"NOTAPCAP" + bytes(40)))
        with self.assertRaises(ValueError):
            load_pcap(self.write(pcap_bytes([], linktype=113)))          # not Ethernet
        arp = arp_frame(2, MAC_X, MAC_X, (10, 0, 0, 1), ZERO, (10, 0, 0, 2))
        with self.assertRaises(ValueError):
            load_pcap(self.write(pcap_bytes([(1, 0, arp)])[:-5]))        # truncated

    def test_loaded_packets_work_with_r3(self):
        frames = [(100 + i, 0, arp_frame(2, MAC_X, MAC_X, (10, 0, 0, 1), ZERO, (10, 0, 0, 2)))
                  for i in range(5)]
        packets = load_pcap(self.write(pcap_bytes(frames)))
        alerts = ReplyFrequencyDetector(threshold=5, time_window=5).process_packets(packets)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_mac"], "08:00:27:AA:BB:CC")


class TestSuppliedCorpus(unittest.TestCase):
    """Regression checks against the supplied ARPint PCAP corpus."""

    def test_expected_number_of_runs(self):
        self.assertEqual(len(list_runs("benign")), 4)
        self.assertEqual(len(list_runs("abnormal")), 4)

    def test_no_benign_alerts_at_project_configurations(self):
        for threshold, window in CONFIGS:
            for path in list_runs("benign"):
                with self.subTest(file=path.name, threshold=threshold, window=window):
                    d = ReplyFrequencyDetector(threshold, window)
                    self.assertEqual(d.process_packets(load_pcap(path)), [])

    def test_frequency_attacks_alert_at_project_configurations(self):
        for threshold, window in CONFIGS:
            for name in ("A3.pcap", "A4.pcap"):
                with self.subTest(file=name, threshold=threshold, window=window):
                    d = ReplyFrequencyDetector(threshold, window)
                    self.assertTrue(d.process_packets(load_pcap(DATA_DIR / "abnormal" / name)))


if __name__ == "__main__":
    unittest.main()
