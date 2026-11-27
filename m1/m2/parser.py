import csv
import glob
import os
from scapy.all import rdpcap, ARP

CAPTURES_DIR = os.path.join(os.path.dirname(__file__), "..", "captures")
BENIGN_DIR = os.path.join(CAPTURES_DIR, "benign")
ABNORMAL_DIR = os.path.join(CAPTURES_DIR, "abnormal")
OUT_DIR = os.path.join(os.path.dirname(__file__), "output")
os.makedirs(OUT_DIR, exist_ok=True)


def parse_pcap(path):
    """Extract ARP fields from one pcap. Returns a list of dicts, time-ordered."""
    packets = rdpcap(path)
    records = []
    for pkt in packets:
        if ARP in pkt:
            arp = pkt[ARP]
            if arp.psrc == "0.0.0.0":
                continue  # ARP probe, not a real sender mapping
            records.append({
                "file": os.path.basename(path),
                "timestamp": float(pkt.time),
                "opcode": arp.op,
                "sender_ip": arp.psrc,   
                "sender_mac": arp.hwsrc,
                "target_ip": arp.pdst,
                "target_mac": arp.hwdst,
            })
    records.sort(key=lambda r: r["timestamp"])
    return records


def parse_all(directory):
    all_records = []
    for path in sorted(glob.glob(os.path.join(directory, "*.pcap"))):
        all_records.extend(parse_pcap(path))
    return all_records


def build_baseline(benign_records):
    """Legitimate IP -> MAC baseline, built only from benign traffic.
    Uses the first-seen MAC per IP (since B4 intentionally changes one,
    this captures only the ORIGINAL legitimate mapping)."""
    baseline = {}
    for r in benign_records:
        ip = r["sender_ip"]
        if ip not in baseline:
            baseline[ip] = r["sender_mac"]
    return baseline


def detect_r1_mapping_change(records, baseline):
    """R1: flag when an IP's observed MAC differs from the baseline MAC.
    Resets to baseline at the start of each file, since each PCAP is an
    independent experiment, not a continuous capture."""
    alerts = []
    from itertools import groupby

    for file_name, group in groupby(records, key=lambda r: r["file"]):
        current_mapping = dict(baseline)
        for r in group:
            ip, mac = r["sender_ip"], r["sender_mac"]
            known_mac = current_mapping.get(ip)
            if known_mac is not None and known_mac != mac:
                alerts.append({
                    "rule": "R1_mapping_change",
                    "timestamp": r["timestamp"],
                    "file": r["file"],
                    "ip": ip,
                    "old_mac": known_mac,
                    "new_mac": mac,
                })
            current_mapping[ip] = mac
    return alerts


def detect_r2_unsolicited_reply(records):
    """R2: flag an ARP reply (op=2) with no preceding matching request.
    A reply is 'solicited' if we've seen a request asking about that IP
    (request.pdst == reply.psrc) before it, from the file's start."""
    alerts = []
    pending_requests = set()  # IPs that have been asked about
    for r in records:
        if r["opcode"] == 1:  # request: who-has target_ip
            pending_requests.add(r["target_ip"])
        elif r["opcode"] == 2:  # reply: sender_ip is-at sender_mac
            if r["sender_ip"] not in pending_requests:
                alerts.append({
                    "rule": "R2_unsolicited_reply",
                    "timestamp": r["timestamp"],
                    "file": r["file"],
                    "ip": r["sender_ip"],
                    "mac": r["sender_mac"],
                    "target_ip": r["target_ip"],
                })
            # once answered, that pending "who has X" is resolved
            pending_requests.discard(r["sender_ip"])
    return alerts


def write_csv(path, rows, fieldnames):
    with open(path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


if __name__ == "__main__":
    benign_records = parse_all(BENIGN_DIR)
    abnormal_records = parse_all(ABNORMAL_DIR)
    all_records = benign_records + abnormal_records

    write_csv(
        os.path.join(OUT_DIR, "parsed_packets.csv"),
        all_records,
        ["file", "timestamp", "opcode", "sender_ip", "sender_mac", "target_ip", "target_mac"],
    )

    baseline = build_baseline(benign_records)
    write_csv(
        os.path.join(OUT_DIR, "baseline.csv"),
        [{"ip": ip, "mac": mac} for ip, mac in baseline.items()],
        ["ip", "mac"],
    )

    r1_alerts = detect_r1_mapping_change(all_records, baseline)
    r2_alerts = detect_r2_unsolicited_reply(all_records)

    write_csv(
        os.path.join(OUT_DIR, "r1_alerts.csv"),
        r1_alerts,
        ["rule", "timestamp", "file", "ip", "old_mac", "new_mac"],
    )
    write_csv(
        os.path.join(OUT_DIR, "r2_alerts.csv"),
        r2_alerts,
        ["rule", "timestamp", "file", "ip", "mac", "target_ip"],
    )

    print(f"Parsed {len(all_records)} ARP packets")
    print(f"Baseline: {baseline}")
    print(f"R1 alerts: {len(r1_alerts)}")
    print(f"R2 alerts: {len(r2_alerts)}")
    print(f"Output written to {OUT_DIR}")