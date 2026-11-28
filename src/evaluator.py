from pathlib import Path
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
GT_PATH = ROOT / "labels" / "ground_truth.csv"
ALERTS_PATH = ROOT / "results" / "r4_alerts.csv"
COFIRE_PATH = ROOT / "results" / "r4_cofire.csv"
OUT_DIR = ROOT / "results"

GRACE_PERIOD_S = 2.0
CONFIG_META = {
    "E1": (3, 1.0),
    "E2": (5, 1.0),
    "E3": (5, 2.0),
    "E4": (5, 5.0),
    "E5": (10, 2.0),
    "E6": (10, 5.0),
}


def safe_div(num, den):
    return "N/A" if den == 0 else round(num / den, 4)


def compute_f1(precision, recall):
    if precision == "N/A" or recall == "N/A" or (precision + recall) == 0:
        return "N/A"
    return round(2 * precision * recall / (precision + recall), 4)


def summarize_latency(latencies_ms):
    """Return median, IQR (primary), mean, std (supplementary) in ms, plus detected count n."""
    n = len(latencies_ms)
    if n == 0:
        return {
            "detected_n": 0,
            "latency_median_ms": "N/A",
            "latency_iqr_ms": "N/A",
            "latency_mean_ms": "N/A",
            "latency_std_ms": "N/A",
        }
    arr = np.array(latencies_ms, dtype=float)
    q75, q25 = np.percentile(arr, [75, 25])
    return {
        "detected_n": n,
        "latency_median_ms": round(float(np.median(arr)), 3),
        "latency_iqr_ms": round(float(q75 - q25), 3),
        "latency_mean_ms": round(float(np.mean(arr)), 3),
        "latency_std_ms": round(float(np.std(arr, ddof=1)), 3) if n > 1 else 0.0,
    }


def evaluate_rule_subset(gt_df, rule_alerts, rule_label, config_label, r2_mode_label):
    """Event-level evaluation with 2-second grace window and exact PCAP latency."""
    tp = fp = tn = fn = 0
    raw_alerts_benign = 0
    raw_alerts_abnormal = 0
    latencies_ms = []
    event_records = []

    for _, row in gt_df.iterrows():
        sid = row["scenario_id"]
        cls = row["class"]
        start_ts = float(row["event_start_ts"])
        end_ts = float(row["event_end_ts"])

        sub = rule_alerts[rule_alerts["scenario_id"] == sid]
        raw_count = len(sub)

        if cls == "abnormal":
            raw_alerts_abnormal += raw_count
            in_window = sub[
                (sub["timestamp"] >= start_ts)
                & (sub["timestamp"] <= end_ts + GRACE_PERIOD_S)
            ]
            if len(in_window) > 0:
                tp += 1
                outcome = "TP"
                first_alert_ts = float(in_window["timestamp"].min())
                lat_s = first_alert_ts - start_ts
                lat_ms = lat_s * 1000.0
                latencies_ms.append(lat_ms)
            else:
                fn += 1
                outcome = "FN"
                first_alert_ts = np.nan
                lat_s = np.nan
                lat_ms = np.nan
        else:
            raw_alerts_benign += raw_count
            if raw_count > 0:
                fp += 1
                outcome = "FP"
                first_alert_ts = float(sub["timestamp"].min())
            else:
                tn += 1
                outcome = "TN"
                first_alert_ts = np.nan
            lat_s = np.nan
            lat_ms = np.nan

        event_records.append({
            "rule": rule_label,
            "config": config_label,
            "r2_mode": r2_mode_label,
            "run_id": row["run_id"],
            "scenario_id": sid,
            "class": cls,
            "scenario": row["scenario"],
            "raw_alerts": raw_count,
            "outcome": outcome,
            "event_start_ts": start_ts,
            "first_alert_ts": first_alert_ts,
            "latency_s": round(lat_s, 6) if pd.notna(lat_s) else ("Missed" if cls == "abnormal" else "N/A"),
            "latency_ms": round(lat_ms, 3) if pd.notna(lat_ms) else ("Missed" if cls == "abnormal" else "N/A"),
        })

    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    fpr = safe_div(fp, fp + tn)
    f1 = compute_f1(precision, recall)
    lat_stats = summarize_latency(latencies_ms)

    summary = {
        "rule": rule_label,
        "config": config_label,
        "r2_mode": r2_mode_label,
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "f1": f1,
        "raw_alerts_benign": raw_alerts_benign,
        "raw_alerts_abnormal": raw_alerts_abnormal,
        "raw_alerts_total": raw_alerts_benign + raw_alerts_abnormal,
        **lat_stats,
    }
    return summary, event_records


def main():
    gt_df = pd.read_csv(GT_PATH)
    alerts_df = pd.read_csv(ALERTS_PATH)
    cofire_df = pd.read_csv(COFIRE_PATH)

    n_benign = int((gt_df["class"] == "benign").sum())
    n_abnormal = int((gt_df["class"] == "abnormal").sum())

    all_events = []
    rule_comparison_rows = []
    threshold_rows = []

    # 1. Config-independent rules: R1, R2-basic, R2-exempt
    r1_slice = alerts_df[
        (alerts_df["emitted_rule"] == "R1")
        & (alerts_df["config"] == "E1")
        & (alerts_df["r2_mode"] == "R2-basic")
    ]
    r1_sum, r1_evts = evaluate_rule_subset(gt_df, r1_slice, "R1", "BASE", "N/A")
    rule_comparison_rows.append(r1_sum)
    all_events.extend(r1_evts)

    for mode in ("R2-basic", "R2-exempt"):
        r2_slice = alerts_df[
            (alerts_df["emitted_rule"] == "R2")
            & (alerts_df["config"] == "E1")
            & (alerts_df["r2_mode"] == mode)
        ]
        r2_sum, r2_evts = evaluate_rule_subset(gt_df, r2_slice, mode, "BASE", mode)
        rule_comparison_rows.append(r2_sum)
        all_events.extend(r2_evts)

    # 2. Threshold-dependent rules: R3 and R4 across E1-E6
    for cfg, (n_thr, t_win) in CONFIG_META.items():
        r3_slice = alerts_df[
            (alerts_df["emitted_rule"] == "R3")
            & (alerts_df["config"] == cfg)
            & (alerts_df["r2_mode"] == "R2-basic")
        ]
        r3_sum, r3_evts = evaluate_rule_subset(gt_df, r3_slice, "R3", cfg, "N/A")
        threshold_rows.append({"threshold_N": n_thr, "window_T_s": t_win, **r3_sum})
        all_events.extend(r3_evts)
        if cfg == "E2":
            rule_comparison_rows.append({**r3_sum, "rule": "R3 (E2: N=5, T=1s)"})

        for mode in ("R2-basic", "R2-exempt"):
            r4_slice = alerts_df[
                (alerts_df["emitted_rule"] == "R4")
                & (alerts_df["config"] == cfg)
                & (alerts_df["r2_mode"] == mode)
            ]
            r4_sum, r4_evts = evaluate_rule_subset(gt_df, r4_slice, "R4", cfg, mode)
            threshold_rows.append({"threshold_N": n_thr, "window_T_s": t_win, **r4_sum})
            all_events.extend(r4_evts)
            if cfg == "E2" and mode == "R2-basic":
                rule_comparison_rows.append({**r4_sum, "rule": "R4 (E2, R2-basic)"})

    # 3. Reference baselines (Always Alert & Never Alert)
    aa_p = safe_div(n_abnormal, n_abnormal + n_benign)
    aa_r = safe_div(n_abnormal, n_abnormal)
    rule_comparison_rows.append({
        "rule": "Baseline: Always Alert", "config": "REF", "r2_mode": "N/A",
        "TP": n_abnormal, "FP": n_benign, "TN": 0, "FN": 0,
        "precision": aa_p, "recall": aa_r, "fpr": 1.0, "f1": compute_f1(aa_p, aa_r),
        "raw_alerts_benign": n_benign, "raw_alerts_abnormal": n_abnormal,
        "raw_alerts_total": n_benign + n_abnormal,
        "detected_n": 0, "latency_median_ms": "N/A", "latency_iqr_ms": "N/A",
        "latency_mean_ms": "N/A", "latency_std_ms": "N/A",
    })
    rule_comparison_rows.append({
        "rule": "Baseline: Never Alert", "config": "REF", "r2_mode": "N/A",
        "TP": 0, "FP": 0, "TN": n_benign, "FN": n_abnormal,
        "precision": "N/A", "recall": 0.0, "fpr": 0.0, "f1": "N/A",
        "raw_alerts_benign": 0, "raw_alerts_abnormal": 0, "raw_alerts_total": 0,
        "detected_n": 0, "latency_median_ms": "N/A", "latency_iqr_ms": "N/A",
        "latency_mean_ms": "N/A", "latency_std_ms": "N/A",
    })

    # 4. Head-to-head R2-basic vs R2-exempt per scenario
    events_df = pd.DataFrame(all_events)
    r2_evts = events_df[events_df["rule"].isin(["R2-basic", "R2-exempt"])]
    r2_comp = r2_evts.pivot_table(
        index=["scenario_id", "class", "scenario"],
        columns="rule",
        values=["raw_alerts", "outcome"],
        aggfunc="first",
    ).reset_index()
    r2_comp.columns = [f"{c[0]}_{c[1]}" if c[1] else c[0] for c in r2_comp.columns]
    order = {sid: i for i, sid in enumerate(gt_df["scenario_id"])}
    r2_comp = r2_comp.sort_values(by="scenario_id", key=lambda s: s.map(order))

    # 5. Write all 5 evaluation CSVs
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    comp_df = pd.DataFrame(rule_comparison_rows)
    thr_df = pd.DataFrame(threshold_rows)

    comp_df.to_csv(OUT_DIR / "m4_rule_comparison.csv", index=False)
    r2_comp.to_csv(OUT_DIR / "m4_r2_comparison.csv", index=False)
    thr_df.to_csv(OUT_DIR / "m4_threshold_sensitivity.csv", index=False)
    events_df.to_csv(OUT_DIR / "m4_latency_details.csv", index=False)
    cofire_df.to_csv(OUT_DIR / "m4_cofire_summary.csv", index=False)

    print("=== 1. RULE-WISE COMPARISON (COMMON 8-EVENT CORPUS) ===")
    print(comp_df[["rule", "TP", "FP", "TN", "FN", "precision", "recall", "fpr", "f1", "raw_alerts_total", "latency_median_ms"]].to_string(index=False))

    print("\n=== 2. R3 THRESHOLD SENSITIVITY (E1-E6) ===")
    r3_thr = thr_df[thr_df["rule"] == "R3"]
    print(r3_thr[["config", "threshold_N", "window_T_s", "TP", "FP", "precision", "recall", "f1", "raw_alerts_total", "latency_median_ms", "latency_iqr_ms"]].to_string(index=False))

    print("\n=== 3. R4 CO-FIRE COUNTS ===")
    print(cofire_df[cofire_df["r2_mode"] == "R2-basic"].to_string(index=False))
    print("\nSaved 5 CSV files to results/.")


if __name__ == "__main__":
    main()
