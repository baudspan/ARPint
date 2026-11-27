"""
sample_data.py - SYNTHETIC (simulated) ARP packets for testing R3.

None of this is real network traffic. Each packet is a dictionary:
    timestamp : seconds (float)         - when the packet was seen
    src_ip    : sender IPv4 address     - copied into alerts
    src_mac   : sender MAC address      - key used by R3 for counting
    dst_ip    : target IPv4 address     - not used by R3
    dst_mac   : target MAC address      - not used by R3
    opcode    : 1 = request, 2 = reply  - R3 counts only opcode 2
"""

GATEWAY = ("192.168.1.1", "00:11:22:33:44:01")
DEVICE_A = ("192.168.1.10", "AA:11:22:33:44:55")
DEVICE_B = ("192.168.1.20", "BB:11:22:33:44:55")
DEVICE_C = ("192.168.1.30", "CC:11:22:33:44:55")
BUSY_DEVICE = ("192.168.1.40", "DD:11:22:33:44:55")   # benign but chatty
ATTACKER_1 = ("192.168.1.99", "EE:11:22:33:44:55")    # simulated high-frequency sender
ATTACKER_2 = ("192.168.1.98", "FF:11:22:33:44:55")    # simulated second sender
BROADCAST_ZERO_MAC = "00:00:00:00:00:00"              # target MAC in a request


def make_packet(timestamp, src, dst, opcode):
    """Build one packet dictionary. src and dst are (ip, mac) tuples."""
    return {
        "timestamp": timestamp,
        "src_ip": src[0],
        "src_mac": src[1],
        "dst_ip": dst[0],
        "dst_mac": dst[1],
        "opcode": opcode,
    }


def _burst(start, count, interval, src, dst=GATEWAY, opcode=2):
    return [make_packet(round(start + i * interval, 6), src, dst, opcode)
            for i in range(count)]


def _sorted(packets):
    return sorted(packets, key=lambda p: p["timestamp"])


# ---- ordinary traffic: a few devices, replies seconds apart, a few requests ----
_normal_replies = []
for _t in (1000.0, 1003.0, 1007.5, 1012.0, 1018.0, 1025.0):
    _normal_replies.append(make_packet(_t, DEVICE_A, GATEWAY, 2))
for _t in (1001.0, 1009.0, 1020.0):
    _normal_replies.append(make_packet(_t, DEVICE_B, GATEWAY, 2))
for _t in (1004.0, 1015.0):
    _normal_replies.append(make_packet(_t, DEVICE_C, GATEWAY, 2))
_normal_requests = [
    make_packet(_t, GATEWAY, (DEVICE_A[0], BROADCAST_ZERO_MAC), 1)
    for _t in (999.5, 1002.5, 1006.5, 1011.5, 1017.5)
]
NORMAL_TRAFFIC = _sorted(_normal_replies + _normal_requests)

# ---- benign but bursty: ordinary traffic + one chatty device (12 replies in 5.5 s) ----
BUSY_BENIGN_TRAFFIC = _sorted(NORMAL_TRAFFIC + _burst(1010.0, 12, 0.5, BUSY_DEVICE))

# ---- abnormal: ordinary traffic + one sender doing 10 replies/s for 6 s (60 replies) ----
ABNORMAL_ONE_MAC = _sorted(NORMAL_TRAFFIC + _burst(1010.0, 60, 0.1, ATTACKER_1))

# ---- abnormal: ordinary traffic + two senders (60 replies at 10/s, 25 replies at 5/s) ----
ABNORMAL_TWO_MACS = _sorted(
    NORMAL_TRAFFIC
    + _burst(1010.0, 60, 0.1, ATTACKER_1)
    + _burst(1011.0, 25, 0.2, ATTACKER_2)
)

# (name, traffic type label, packets) - used by main.py and experiments.py
DATASETS = [
    ("normal_ordinary", "normal", NORMAL_TRAFFIC),
    ("normal_busy_device", "normal (benign but bursty)", BUSY_BENIGN_TRAFFIC),
    ("abnormal_one_mac", "abnormal", ABNORMAL_ONE_MAC),
    ("abnormal_two_macs", "abnormal", ABNORMAL_TWO_MACS),
]
