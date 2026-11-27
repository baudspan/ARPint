"""
m2_adapter.py  —  bridges Member 2's parser.py into the Member 3 pipeline.

Member 2's field names:   sender_ip, sender_mac, target_ip, target_mac
Member 3's pipeline uses: src_ip,    src_mac,    dst_ip,    dst_mac

Member 2's alert keys:
  R1 → rule="R1_mapping_change", ip=..., new_mac=..., old_mac=...
  R2 → rule="R2_unsolicited_reply", ip=..., mac=..., target_ip=...

Member 3's R4 (CombinedDetector) needs:
  rule, timestamp, src_mac, src_ip

This module provides two drop-in detector classes with the same
process_packet(packet) interface as reference_rules.py so that
pipeline.py can import them without any other changes.
"""


def _norm(mac: str) -> str:
    return str(mac).strip().upper()


# ---------------------------------------------------------------------------
# Packet-field translation
# ---------------------------------------------------------------------------

def m2_to_m3_packet(pkt: dict) -> dict:
    """
    Translate a Member 2 packet dict (sender_*/target_*) into a Member 3
    packet dict (src_*/dst_*).  Passes through any extra keys unchanged.
    Operates on a copy so the original is never mutated.
    """
    out = dict(pkt)
    # Rename fields — keep old keys too so nothing breaks if they're used elsewhere
    if "sender_ip" in out and "src_ip" not in out:
        out["src_ip"] = out["sender_ip"]
    if "sender_mac" in out and "src_mac" not in out:
        out["src_mac"] = out["sender_mac"]
    if "target_ip" in out and "dst_ip" not in out:
        out["dst_ip"] = out["target_ip"]
    if "target_mac" in out and "dst_mac" not in out:
        out["dst_mac"] = out["target_mac"]
    return out


# ---------------------------------------------------------------------------
# R1 adapter  —  wraps Member 2's detect_r1_mapping_change logic
# ---------------------------------------------------------------------------

class MappingChangeDetector:
    """
    R1: IP–MAC mapping-change detection.

    Mirrors Member 2's stateful per-file logic but as a streaming
    process_packet() interface compatible with Member 3's pipeline.

    State resets between independent PCAP runs by calling reset().
    In pipeline.py every PCAP is processed fresh, so the state is
    naturally reset at the start of each file.
    """

    def __init__(self, baseline: dict):
        """
        baseline: {ip: mac} trusted mapping built from benign traffic.
        Uses ARP sender IPs; ARP probes (sender IP 0.0.0.0) are skipped.
        """
        self.baseline = {ip: _norm(mac) for ip, mac in baseline.items()}
        # Current observed mapping — starts as a copy of the trusted baseline
        # and may update as packets arrive (like Member 2's current_mapping).
        self._current = dict(self.baseline)

    def reset(self):
        """Reset observed mapping to the trusted baseline (call between PCAPSs)."""
        self._current = dict(self.baseline)

    def process_packet(self, packet: dict) -> dict | None:
        """
        Accepts both M2-style (sender_ip/sender_mac) and M3-style
        (src_ip/src_mac) packet dicts.  Returns an R1 alert dict or None.
        """
        p = m2_to_m3_packet(packet)
        ip = p.get("src_ip", "")
        mac = _norm(p.get("src_mac", ""))
        ts = float(p.get("timestamp", 0))

        if ip == "0.0.0.0" or not ip or not mac:
            return None  # ARP probe or incomplete packet

        known = self._current.get(ip)
        alert = None
        if known is not None and known != mac:
            alert = {
                "rule": "R1",
                "timestamp": ts,
                "src_mac": mac,
                "src_ip": ip,
                "old_mac": known,
                "message": f"{ip} is {known} in baseline but {mac} was seen",
            }
        self._current[ip] = mac          # update like Member 2 does
        return alert


# ---------------------------------------------------------------------------
# R2 adapter  —  wraps Member 2's detect_r2_unsolicited_reply logic
# ---------------------------------------------------------------------------

class UnsolicitedReplyDetector:
    """
    R2: Unsolicited-reply detection.

    Member 2 tracks which IPs have been asked about (pending_requests) and
    flags a reply whose sender_ip is not in that set.  This adapter adds:
      • per-packet streaming (process_packet interface)
      • the R2-exempt option (gratuitous ARP: sender_ip == target_ip)
      • the alert keys that R4 needs: rule="R2", timestamp, src_mac, src_ip
    """

    def __init__(self, request_window: float = 5.0, exempt_gratuitous: bool = False):
        """
        request_window: seconds a pending request stays valid (sliding window).
                        Member 2's original version never expires requests; this
                        adds a window to match the M3 reference_rules behaviour.
        exempt_gratuitous: if True, replies where sender_ip == target_ip
                           (gratuitous ARP) are not flagged (R2-exempt mode).
        """
        self.request_window = request_window
        self.exempt = exempt_gratuitous
        # list of (timestamp, target_ip) for pending "who-has" requests
        self._requests: list[tuple[float, str]] = []

    def process_packet(self, packet: dict) -> dict | None:
        """
        Accepts both M2-style and M3-style packet dicts.
        Returns an R2 alert dict or None.
        """
        p = m2_to_m3_packet(packet)
        ts = float(p.get("timestamp", 0))
        opcode = int(p.get("opcode", 0))
        src_ip = p.get("src_ip", "")
        src_mac = _norm(p.get("src_mac", ""))
        dst_ip = p.get("dst_ip", "")

        if opcode == 1:                             # ARP request: who-has dst_ip?
            self._requests.append((ts, dst_ip))
            return None

        if opcode != 2:
            return None

        # R2-exempt: skip gratuitous ARP (sender == target IP)
        if self.exempt and src_ip == dst_ip:
            return None

        # Expire old requests outside the sliding window
        cutoff = ts - self.request_window
        self._requests = [(t, ip) for t, ip in self._requests if t > cutoff]

        # Solicited if any pending request was asking about this sender's IP
        solicited = any(req_ip == src_ip for _, req_ip in self._requests)

        # Remove the matched request (answered) — mirrors Member 2's discard
        if solicited:
            self._requests = [(t, ip) for t, ip in self._requests if ip != src_ip]
            return None

        return {
            "rule": "R2",
            "timestamp": ts,
            "src_mac": src_mac,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "message": "ARP reply without a recent matching request",
        }
