"""
detection_rules.py - R3: ARP reply-frequency detection.

R3 counts ARP replies (opcode 2) per source MAC address inside a sliding
time window and raises ONE alert per suspicious episode when the count
reaches the threshold.

Window rule: a reply is counted if  now - time_window < timestamp <= now.
The oldest edge is EXCLUSIVE: a reply exactly `time_window` seconds old
is NOT counted.  Alert condition: count >= threshold.

Deduplication: each source MAC has an "alerting" flag. An alert is raised
only when the count reaches the threshold while the flag is False. The flag
is cleared when the count drops below the threshold (or the window empties),
so a later, separate burst raises a new alert.

Out-of-order packets:
  * process_packets(list) sorts a batch by timestamp first (stable sort).
  * process_packet(one)   raises ValueError for a packet older than one
                          already seen, instead of silently miscounting.

High reply frequency is a suspicious INDICATOR, not proof of an attack.
This module knows nothing about packet capture, Scapy or PCAP files; it only
needs dictionaries with the fields listed in REQUIRED_FIELDS.
"""

from collections import deque

ARP_REPLY = 2
REQUIRED_FIELDS = ("timestamp", "src_ip", "src_mac", "opcode")


class ReplyFrequencyDetector:
    def __init__(self, threshold=10, time_window=5.0):
        if isinstance(threshold, bool) or not isinstance(threshold, int) or threshold < 1:
            raise ValueError("threshold must be a positive integer")
        if (isinstance(time_window, bool)
                or not isinstance(time_window, (int, float)) or time_window <= 0):
            raise ValueError("time_window must be a positive number")
        self.threshold = threshold
        self.time_window = time_window
        self._replies = {}             # src_mac -> deque of reply timestamps
        self._alerting = {}            # src_mac -> True while inside an episode
        self._latest_timestamp = None  # newest timestamp seen (any opcode)
        self._peak = {}                # src_mac -> highest window count ever seen

    @property
    def peak_counts(self):
        """Highest reply count seen inside one window, per source MAC.

        Useful for choosing a threshold: on known-benign traffic the peak shows
        how high a normal device's count gets, so the threshold must be above it.
        """
        return dict(self._peak)

    # ---------- validation ----------
    @staticmethod
    def _parse(packet):
        """Check a packet dict and return (timestamp, opcode, src_mac, src_ip)."""
        if not isinstance(packet, dict):
            raise ValueError("packet must be a dictionary")
        missing = [f for f in REQUIRED_FIELDS if packet.get(f) is None]
        if missing:
            raise ValueError(f"packet is missing field(s): {missing}")
        try:
            timestamp = float(packet["timestamp"])
            opcode = int(packet["opcode"])
        except (TypeError, ValueError):
            raise ValueError("timestamp must be a number and opcode an integer")
        src_mac = str(packet["src_mac"]).strip().upper()  # aa:.. and AA:.. = same device
        if not src_mac:
            raise ValueError("src_mac must not be empty")
        return timestamp, opcode, src_mac, packet["src_ip"]

    # ---------- main logic ----------
    def process_packet(self, packet):
        """Process ONE packet. Returns an alert dict, or None."""
        timestamp, opcode, src_mac, src_ip = self._parse(packet)

        if self._latest_timestamp is not None and timestamp < self._latest_timestamp:
            raise ValueError(
                f"out-of-order packet: {timestamp} is older than {self._latest_timestamp}. "
                "Use process_packets() to sort a batch first."
            )
        self._latest_timestamp = timestamp

        if opcode != ARP_REPLY:        # requests (opcode 1) etc. are ignored
            return None

        window = self._replies.setdefault(src_mac, deque())

        # 1. Drop replies that are too old (oldest edge is exclusive).
        cutoff = timestamp - self.time_window
        while window and window[0] <= cutoff:
            window.popleft()
        if not window:                 # silence for a full window: old episode is over
            self._alerting[src_mac] = False

        # 2. Count this reply.
        window.append(timestamp)
        count = len(window)
        if count > self._peak.get(src_mac, 0):
            self._peak[src_mac] = count

        # 3. Decide whether to alert.
        if count >= self.threshold:
            if not self._alerting.get(src_mac, False):
                self._alerting[src_mac] = True
                return {
                    "rule": "R3",
                    "status": "SUSPICIOUS",
                    "src_mac": src_mac,
                    "src_ip": src_ip,
                    "reply_count": count,
                    "time_window": self.time_window,
                    "threshold": self.threshold,
                    "timestamp": timestamp,
                    "message": "High ARP reply frequency detected",
                }
            return None                # same episode, already reported
        self._alerting[src_mac] = False    # count fell below threshold: episode over
        return None

    def process_packets(self, packets):
        """Process a batch (any order). Sorts by timestamp, returns list of alerts."""
        for packet in packets:         # validate everything before sorting
            self._parse(packet)
        ordered = sorted(packets, key=lambda p: float(p["timestamp"]))
        alerts = []
        for packet in ordered:
            alert = self.process_packet(packet)
            if alert is not None:
                alerts.append(alert)
        return alerts
