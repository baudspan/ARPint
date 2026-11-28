import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pcap_loader import load_pcap

CAPTURES = ROOT / "data" / "captures"
LABELS_OUT = ROOT / "labels" / "ground_truth.csv"


def load_baseline():
    with (CAPTURES / "ip_mac.csv").open(newline="", encoding="utf-8") as f:
        return {row["ip"]: row["mac"].strip().upper() for row in csv.DictReader(f)}


def find_event_window(scenario_id, packets, baseline):
    """Find first/last packet matching the controlled scenario signature."""
    if scenario_id in ("B1", "B2"):
        matching = packets
        sig = "all_normal_arp_packets"

    elif scenario_id == "B3":
        # Gratuitous ARP from Kali (sender IP == target IP)
        matching = [p for p in packets if p["src_ip"] == p["dst_ip"]]
        sig = "gratuitous_arp_src_eq_dst"

    elif scenario_id == "B4":
        # Legitimate Peer MAC change (192.168.10.20 with new MAC, excluding 0.0.0.0 probes)
        matching = [
            p for p in packets
            if p["src_ip"] == "192.168.10.20"
            and p["src_mac"] != baseline["192.168.10.20"]
        ]
        sig = "legit_mac_change_192.168.10.20"

    elif scenario_id == "A1":
        # Spoofed mapping conflict claiming 192.168.10.20 with non-baseline MAC
        matching = [
            p for p in packets
            if p["src_ip"] == "192.168.10.20"
            and p["src_mac"] != baseline["192.168.10.20"]
        ]
        sig = "spoofed_mac_for_192.168.10.20"

    elif scenario_id in ("A2", "A3"):
        # Unsolicited / high-frequency ARP replies from Kali (192.168.10.30)
        matching = []
        recent_requests = []
        for p in packets:
            if p["opcode"] == 1:
                recent_requests.append((p["timestamp"], p["src_ip"], p["dst_ip"]))
            elif p["opcode"] == 2 and p["src_ip"] == "192.168.10.30":
                solicited = any(
                    req[1] == p["dst_ip"]
                    and req[2] == p["src_ip"]
                    and (p["timestamp"] - req[0]) <= 5.0
                    for req in recent_requests
                )
                if not solicited:
                    matching.append(p)
        sig = "unsolicited_arp_replies_from_192.168.10.30"

    elif scenario_id == "A4":
        # High-frequency conflicting ARP replies claiming 192.168.10.20
        matching = [
            p for p in packets
            if p["opcode"] == 2
            and p["src_ip"] == "192.168.10.20"
            and p["src_mac"] != baseline["192.168.10.20"]
        ]
        sig = "high_freq_spoofed_replies_for_192.168.10.20"

    else:
        raise ValueError(f"Unknown scenario_id: {scenario_id}")

    if not matching:
        raise RuntimeError(f"No packets matched signature for {scenario_id}")

    return matching[0]["timestamp"], matching[-1]["timestamp"], len(matching), sig


def main():
    baseline = load_baseline()
    with (CAPTURES / "log.csv").open(newline="", encoding="utf-8") as f:
        log_rows = list(csv.DictReader(f))

    gt_rows = []
    for entry in log_rows:
        folder = "benign" if entry["label"] == "benign" else "abnormal"
        pcap_path = CAPTURES / folder / entry["file"]
        packets = load_pcap(pcap_path)
        start_ts, end_ts, evt_pkts, sig = find_event_window(entry["id"], packets, baseline)

        gt_rows.append({
            "run_id": f"{entry['id']}_01",
            "scenario_id": entry["id"],
            "class": entry["label"],
            "scenario": entry["scenario"],
            "capture": entry["file"],
            "pcap_path": f"data/captures/{folder}/{entry['file']}",
            "log_start_time": entry["start_time"],
            "total_arp_packets": len(packets),
            "event_packets": evt_pkts,
            "event_start_ts": f"{start_ts:.6f}",
            "event_end_ts": f"{end_ts:.6f}",
            "event_duration_s": f"{end_ts - start_ts:.6f}",
            "signature_rule": sig,
        })

    LABELS_OUT.parent.mkdir(parents=True, exist_ok=True)
    with LABELS_OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(gt_rows[0].keys()))
        writer.writeheader()
        writer.writerows(gt_rows)

    print(f"Created {LABELS_OUT} with {len(gt_rows)} labelled events.")


if __name__ == "__main__":
    main()
