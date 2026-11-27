"""
reference_rules.py - MINIMAL STAND-INS for R1 and R2, so R4 can be run end to end.

Member 2 owns the real R1 and R2. These stand-ins exist only because those
files were not in the shared folder. They emit the same alert fields that R4
needs (rule, timestamp, src_mac, src_ip), so Member 2's versions can replace
them without any change to combined_rule.py. If Member 2's rules behave
differently (for example dedup per episode), R4 results will change.

R1  IP-MAC mapping change: sender IP is in the trusted baseline but the sender
    MAC differs. The baseline is never updated by suspicious packets.
    ARP probes (sender IP 0.0.0.0) are skipped.
R2  Unsolicited reply: a reply (opcode 2) with no matching request seen within
    `request_window` seconds. A request "matches" when its sender IP equals the
    reply's target IP and its target IP equals the reply's sender IP.
    exempt_gratuitous=True gives R2-exempt: replies/requests whose sender IP
    equals target IP are never flagged. False gives R2-basic.
Both emit one alert per offending packet.
"""

ARP_REQUEST, ARP_REPLY = 1, 2


def _norm(mac):
    return str(mac).strip().upper()


class MappingChangeDetector:                       # R1
    def __init__(self, baseline):
        self.baseline = {ip: _norm(mac) for ip, mac in baseline.items()}

    def process_packet(self, p):
        ip, mac = p["src_ip"], _norm(p["src_mac"])
        if ip == "0.0.0.0" or ip not in self.baseline or self.baseline[ip] == mac:
            return None
        return {"rule": "R1", "timestamp": float(p["timestamp"]), "src_mac": mac,
                "src_ip": ip,
                "message": f"{ip} is {self.baseline[ip]} in baseline but {mac} was seen"}


class UnsolicitedReplyDetector:                    # R2
    def __init__(self, request_window=5.0, exempt_gratuitous=False):
        self.request_window = request_window
        self.exempt = exempt_gratuitous
        self._requests = []                        # (timestamp, sender_ip, target_ip)

    def process_packet(self, p):
        ts = float(p["timestamp"])
        if p["opcode"] == ARP_REQUEST:
            self._requests.append((ts, p["src_ip"], p["dst_ip"]))
            return None
        if p["opcode"] != ARP_REPLY:
            return None
        if self.exempt and p["src_ip"] == p["dst_ip"]:
            return None
        cutoff = ts - self.request_window
        self._requests = [r for r in self._requests if r[0] > cutoff]
        if any(r[1] == p["dst_ip"] and r[2] == p["src_ip"] for r in self._requests):
            return None
        return {"rule": "R2", "timestamp": ts, "src_mac": _norm(p["src_mac"]),
                "src_ip": p["src_ip"],
                "message": "ARP reply without a recent matching request"}
