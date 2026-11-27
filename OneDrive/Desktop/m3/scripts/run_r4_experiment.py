"""Run R1/R2/R3 and the R4 combined rule on the supplied ARPint corpus.

R4 requires two different rules to alert for the same ARP sender MAC within
five seconds.  It uses the corpus's independent ip_mac.csv as the R1 baseline.
Run: python run_r4_experiment.py
"""

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from pcap_loader import load_pcap
from pipeline import run_rules

CAPTURES = ROOT / "data" / "captures"
RESULTS = ROOT / "results"
SWEEP = (("E1", 3, 1.0), ("E2", 5, 1.0), ("E3", 5, 2.0),
         ("E4", 5, 5.0), ("E5", 10, 2.0), ("E6", 10, 5.0))
R2_MODES = (("R2-basic", False), ("R2-exempt", True))
R4_WINDOW_SECONDS = 5.0

# A4 is the dedicated combined-pattern scenario. A1-A3 remain in exports to
# make cross-triggering visible, but they do not define R4 recall.
R4_TARGET_SCENARIOS = {"A4"}


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def baseline():
    return {row["ip"]: row["mac"] for row in read_csv(CAPTURES / "ip_mac.csv")}


def capture_path(label):
    return CAPTURES / ("benign" if label["label"] == "benign" else "abnormal") / label["file"]


def write_csv(path, rows):
    # R1/R2/R3/R4 alert dictionaries deliberately have different detail fields.
    # Preserve their union instead of dropping information from the alert log.
    fields = list(dict.fromkeys(field for row in rows for field in row))
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def ratio(n, d):
    return "NA" if d == 0 else round(n / d, 6)


def main():
    RESULTS.mkdir(exist_ok=True)
    labels = read_csv(CAPTURES / "log.csv")
    base = baseline()
    events, alerts, cofires, summaries = [], [], [], []

    for config, threshold, r3_window in SWEEP:
        for r2_mode, r2_exempt in R2_MODES:
            batch = []
            pair_totals = {"R1+R2": 0, "R1+R3": 0, "R2+R3": 0}
            for label in labels:
                packets = load_pcap(capture_path(label))
                output = run_rules(packets, base, threshold, r3_window,
                                   r2_exempt=r2_exempt, r4_window=R4_WINDOW_SECONDS)
                r4_found = output["R4"]
                in_scope = label["label"] == "benign" or label["id"] in R4_TARGET_SCENARIOS
                if not in_scope:
                    outcome = "OUT_OF_SCOPE"
                elif label["label"] == "benign":
                    outcome = "FP" if r4_found else "TN"
                else:
                    outcome = "TP" if r4_found else "FN"
                row = {
                    "config": config, "r2_mode": r2_mode, "r3_threshold": threshold,
                    "r3_window_s": r3_window, "r4_window_s": R4_WINDOW_SECONDS,
                    "scenario_id": label["id"], "class": label["label"],
                    "scenario": label["scenario"], "capture": label["file"],
                    "r4_in_scope": in_scope, "arp_packets": len(packets),
                    "R1_alerts": len(output["R1"]), "R2_alerts": len(output["R2"]),
                    "R3_alerts": len(output["R3"]), "R4_alerts": len(r4_found),
                    "R4_rules": ";".join(r4_found[0]["rules"]) if r4_found else "",
                    "outcome": outcome,
                }
                events.append(row)
                batch.append(row)
                for rule in ("R1", "R2", "R3", "R4"):
                    for alert in output[rule]:
                        alerts.append({**row, "emitted_rule": rule, **alert})
                for pair, count in output["cofire"]["pairs"].items():
                    pair_totals[pair] += count

            scored = [row for row in batch if row["outcome"] != "OUT_OF_SCOPE"]
            counts = {k: sum(row["outcome"] == k for row in scored) for k in ("TP", "FP", "TN", "FN")}
            precision = ratio(counts["TP"], counts["TP"] + counts["FP"])
            recall = ratio(counts["TP"], counts["TP"] + counts["FN"])
            f1 = "NA" if precision == "NA" or recall == "NA" or precision + recall == 0 else round(2 * precision * recall / (precision + recall), 6)
            summaries.append({"config": config, "r2_mode": r2_mode,
                              "r3_threshold": threshold, "r3_window_s": r3_window,
                              **counts, "precision": precision, "recall": recall,
                              "fpr": ratio(counts["FP"], counts["FP"] + counts["TN"]), "f1": f1,
                              "scored_events": len(scored), "out_of_scope_events": len(batch) - len(scored)})
            cofires.append({"config": config, "r2_mode": r2_mode, **pair_totals})

    write_csv(RESULTS / "r4_event_outcomes.csv", events)
    write_csv(RESULTS / "r4_alerts.csv", alerts)
    write_csv(RESULTS / "r4_cofire.csv", cofires)
    write_csv(RESULTS / "r4_summary.csv", summaries)
    print("Wrote R4 event, alert, co-fire and summary CSV files in results/.")
    for row in summaries:
        print("{config} {r2_mode}: TP={TP} FP={FP} TN={TN} FN={FN} F1={f1}".format(**row))


if __name__ == "__main__":
    main()
