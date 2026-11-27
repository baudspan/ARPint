"""Run R3 against the labelled ARPint capture corpus.

This script is deliberately self-contained: it needs only the standard library.
It uses ARP sender MAC addresses (not Ethernet header MACs) because ARP is the
claim being analysed and some handoff captures can have unreliable L2 headers.

Run from this directory:
    python run_r3_experiment.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from detection_rules import ReplyFrequencyDetector
from pcap_loader import load_pcap

CAPTURES = ROOT / "data" / "captures"
LABELS = CAPTURES / "log.csv"
RESULTS = ROOT / "results"

# The six configurations frozen in the project specification.
CONFIGS = (
    ("E1", 3, 1.0),
    ("E2", 5, 1.0),
    ("E3", 5, 2.0),
    ("E4", 5, 5.0),
    ("E5", 10, 2.0),
    ("E6", 10, 5.0),
)

# R3 is designed to evaluate reply floods.  A1/A2 are retained in the raw
# output but excluded from R3 recall: they target R1/R2, respectively.
R3_TARGET_SCENARIOS = {"A3", "A4"}


def load_labels():
    with LABELS.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def capture_path(label):
    folder = "benign" if label["label"] == "benign" else "abnormal"
    return CAPTURES / folder / label["file"]


def write_csv(path, rows, fieldnames):
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def safe_ratio(numerator, denominator):
    return "NA" if denominator == 0 else round(numerator / denominator, 6)


def main():
    RESULTS.mkdir(exist_ok=True)
    labels = load_labels()
    outcomes, alerts, summaries = [], [], []

    for config_id, threshold, window in CONFIGS:
        config_outcomes = []
        for label in labels:
            packets = load_pcap(capture_path(label))
            detector = ReplyFrequencyDetector(threshold=threshold, time_window=window)
            found = detector.process_packets(packets)
            peak = max(detector.peak_counts.values(), default=0)
            in_scope = label["label"] == "benign" or label["id"] in R3_TARGET_SCENARIOS
            detected = bool(found)

            # This is a threshold-crossing delay, not the study's final event
            # latency.  The supplied label file has a run start but no precise
            # malicious-event interval, and A3 contains pre-burst replies.
            # Therefore we measure from the earliest reply in the first alert's
            # qualifying R3 window.  Member 4 should use a recorded generator
            # event start for the report's formal detection-latency calculation.
            first_alert_time = found[0]["timestamp"] if found else ""
            first_alert_source = found[0]["src_mac"] if found else ""
            qualifying_replies = [
                packet["timestamp"] for packet in packets
                if packet["opcode"] == 2
                and packet["src_mac"].upper() == first_alert_source
                and first_alert_time - window < packet["timestamp"] <= first_alert_time
            ]
            threshold_window_start = min(qualifying_replies) if qualifying_replies else ""
            threshold_delay = round(first_alert_time - threshold_window_start, 6) if found else ""

            if not in_scope:
                outcome = "OUT_OF_SCOPE"
            elif label["label"] == "benign":
                outcome = "FP" if detected else "TN"
            else:
                outcome = "TP" if detected else "FN"

            row = {
                "config": config_id, "threshold": threshold, "time_window_s": window,
                "scenario_id": label["id"], "class": label["label"],
                "scenario": label["scenario"], "capture": label["file"],
                "r3_in_scope": in_scope, "arp_packets": len(packets),
                "arp_replies": sum(p["opcode"] == 2 for p in packets),
                "peak_reply_count": peak, "alerts": len(found), "outcome": outcome,
                "first_alert_timestamp": first_alert_time,
                "r3_threshold_window_start_timestamp": threshold_window_start,
                "r3_threshold_crossing_delay_s": threshold_delay,
            }
            outcomes.append(row)
            config_outcomes.append(row)
            for alert in found:
                alerts.append({**row, **alert})

        scored = [row for row in config_outcomes if row["outcome"] != "OUT_OF_SCOPE"]
        counts = {key: sum(row["outcome"] == key for row in scored) for key in ("TP", "FP", "TN", "FN")}
        precision = safe_ratio(counts["TP"], counts["TP"] + counts["FP"])
        recall = safe_ratio(counts["TP"], counts["TP"] + counts["FN"])
        f1 = "NA" if precision == "NA" or recall == "NA" or precision + recall == 0 else round(2 * precision * recall / (precision + recall), 6)
        summaries.append({
            "config": config_id, "threshold": threshold, "time_window_s": window,
            **counts, "precision": precision, "recall": recall,
            "fpr": safe_ratio(counts["FP"], counts["FP"] + counts["TN"]), "f1": f1,
            "scored_events": len(scored), "out_of_scope_events": len(config_outcomes) - len(scored),
        })

    write_csv(RESULTS / "r3_event_outcomes.csv", outcomes, list(outcomes[0]))
    write_csv(RESULTS / "r3_alerts.csv", alerts, list(alerts[0]) if alerts else [])
    write_csv(RESULTS / "r3_summary.csv", summaries, list(summaries[0]))
    print("Wrote results/r3_event_outcomes.csv, results/r3_alerts.csv and results/r3_summary.csv")
    for row in summaries:
        print("{config}: N={threshold}, T={time_window_s}s | TP={TP}, FP={FP}, TN={TN}, FN={FN}, F1={f1}".format(**row))


if __name__ == "__main__":
    main()
