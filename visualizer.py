"""Member 4 Visualization Module (src/visualizer.py).

Reads Member 4 evaluation CSVs from results/ and saves 6 standalone
300-DPI PNG figures into results/figures/ using Seaborn and Matplotlib:
  1. fig1_rule_performance.png     (Qualitative: tab10)
  2. fig2_detection_latency.png    (Qualitative: Paired)
  3. fig3_threshold_latency.png    (Qualitative: tab20c — kept unchanged)
  4. fig4_threshold_raw_alerts.png (Qualitative: Set2)
  5. fig5_outcome_matrix.png       (Diverging: coolwarm)
  6. fig6_cofire_counts.png        (Qualitative: tab20)
"""

from pathlib import Path
import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import ListedColormap
from matplotlib.patches import Patch
import seaborn as sns

ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = ROOT / "results"
FIG_DIR = RESULTS_DIR / "figures"

# Clean light-mode academic styling
sns.set_theme(style="whitegrid", context="notebook", font_scale=1.05)
plt.rcParams.update({
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "axes.edgecolor": "#CBD5E1",
    "grid.color": "#E2E8F0",
    "grid.linestyle": "--",
    "grid.alpha": 0.7,
    "font.family": "sans-serif",
})


def plot_rule_performance(comp_df: pd.DataFrame, out_path: Path):
    """Figure 1: Precision, Recall, and FPR using Qualitative 'tab10'."""
    short_labels = {
        "R1": "R1\n(Mapping)",
        "R2-basic": "R2-basic\n(Unsolicited)",
        "R2-exempt": "R2-exempt\n(Grat. Exempt)",
        "R3 (E2: N=5, T=1s)": "R3\n(E2: N=5, 1s)",
        "R4 (E2, R2-basic)": "R4\n(Combined)",
        "Baseline: Always Alert": "Baseline:\nAlways Alert",
        "Baseline: Never Alert": "Baseline:\nNever Alert",
    }

    df = comp_df.copy()
    df["label"] = df["rule"].map(lambda x: short_labels.get(x, x))
    metrics = ["precision", "recall", "fpr"]
    metric_names = {
        "precision": "Precision",
        "recall": "Recall",
        "fpr": "False-Positive Rate (FPR)",
    }

    cmap = plt.colormaps["tab10"]
    colors = {
        "Precision": cmap(0),
        "Recall": cmap(2),
        "False-Positive Rate (FPR)": cmap(3),
    }

    x = np.arange(len(df))
    width = 0.26
    fig, ax = plt.subplots(figsize=(11.5, 5.2))

    for i, m in enumerate(metrics):
        vals = pd.to_numeric(df[m], errors="coerce")
        plot_vals = vals.fillna(0.0).values
        offset = (i - 1) * width
        bars = ax.bar(
            x + offset,
            plot_vals,
            width=width,
            label=metric_names[m],
            color=colors[metric_names[m]],
            edgecolor="white",
            linewidth=0.8,
            zorder=3,
        )
        for bar, raw_val in zip(bars, vals):
            if pd.isna(raw_val):
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    0.03,
                    "N/A",
                    ha="center",
                    va="bottom",
                    fontsize=8.5,
                    fontweight="bold",
                    color="#64748B",
                )
            else:
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    raw_val + 0.02,
                    f"{raw_val:.2f}",
                    ha="center",
                    va="bottom",
                    fontsize=8.5,
                    color="#1E293B",
                )

    ax.axvline(4.5, color="#94A3B8", linestyle=":", linewidth=1.3, zorder=2)
    ax.text(4.6, 1.07, "Reference Baselines", fontsize=9, color="#475569", style="italic")

    ax.set_xticks(x)
    ax.set_xticklabels(df["label"], fontsize=9.5)
    ax.set_ylim(0, 1.18)
    ax.set_ylabel("Score (0.00 – 1.00)", fontweight="bold")
    ax.set_title(
        "Rule-Wise Classification Performance on the Common 8-Event Corpus",
        fontsize=13,
        fontweight="bold",
        pad=12,
    )
    ax.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CBD5E1", ncol=3)
    sns.despine(ax=ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_detection_latency(events_df: pd.DataFrame, out_path: Path):
    """Figure 2: Detection latency (ms) by scenario using Qualitative 'Paired'."""
    scenarios = ["A1", "A2", "A3", "A4"]
    scenario_labels = [
        "A1\n(Mapping Conflict)",
        "A2\n(Unsolicited Replies)",
        "A3\n(High Reply Freq.)",
        "A4\n(Conflict + High Freq.)",
    ]

    cmap = plt.colormaps["Paired"]
    rule_specs = [
        ("R1", "BASE", "N/A", "R1 (Mapping)", cmap(1)),
        ("R2-basic", "BASE", "R2-basic", "R2 (Unsolicited)", cmap(3)),
        ("R3", "E2", "N/A", "R3 (E2: N=5, T=1s)", cmap(7)),
        ("R4", "E2", "R2-basic", "R4 (Combined, E2)", cmap(9)),
    ]
    missed_color = cmap(5)

    x = np.arange(len(scenarios))
    width = 0.19
    fig, ax = plt.subplots(figsize=(10.5, 5.2))

    max_lat = 0.0
    for i, (rule, cfg, r2m, label, color) in enumerate(rule_specs):
        sub = events_df[
            (events_df["rule"] == rule)
            & (events_df["config"] == cfg)
            & (events_df["r2_mode"].fillna("N/A") == r2m)
        ].set_index("scenario_id")

        heights = []
        annotations = []
        for sid in scenarios:
            row = sub.loc[sid]
            if row["outcome"] == "TP":
                val = float(row["latency_ms"])
                heights.append(val)
                annotations.append((f"{val:.1f} ms" if val > 0 else "0.0 ms", "#1E293B", False))
                max_lat = max(max_lat, val)
            else:
                heights.append(0.0)
                annotations.append(("Missed", missed_color, True))

        offset = (i - 1.5) * width
        bars = ax.bar(
            x + offset,
            heights,
            width=width,
            label=label,
            color=color,
            edgecolor="white",
            linewidth=0.8,
            zorder=3,
        )

        for bar, h, (txt, txt_col, is_missed) in zip(bars, heights, annotations):
            y_pos = h + 20 if not is_missed else 20
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                y_pos,
                txt,
                ha="center",
                va="bottom",
                fontsize=8.2,
                fontweight="bold" if is_missed or h == 0 else "normal",
                color=txt_col,
                rotation=90 if (is_missed or h == 0) else 0,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(scenario_labels, fontsize=9.5)
    ax.set_ylim(0, max(1080, max_lat * 1.24))
    ax.set_ylabel("Detection Latency (ms)", fontweight="bold")
    ax.set_title(
        "Per-Scenario Detection Latency Across Rules (0.0 ms = First-Packet Trigger)",
        fontsize=12.5,
        fontweight="bold",
        pad=12,
    )
    ax.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CBD5E1", ncol=2)
    sns.despine(ax=ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_threshold_latency(thr_df: pd.DataFrame, events_df: pd.DataFrame, out_path: Path):
    """Figure 3 (standalone): R3 detection latency across E1-E6 using Qualitative 'tab20c'."""
    configs = ["E1", "E2", "E3", "E4", "E5", "E6"]
    cfg_labels = [
        "E1\n(N=3, 1s)",
        "E2\n(N=5, 1s)",
        "E3\n(N=5, 2s)",
        "E4\n(N=5, 5s)",
        "E5\n(N=10, 2s)",
        "E6\n(N=10, 5s)",
    ]

    r3_thr = thr_df[thr_df["rule"] == "R3"].set_index("config").loc[configs]
    r3_evts = events_df[events_df["rule"] == "R3"]

    a3_lat = [
        float(r3_evts[(r3_evts["config"] == c) & (r3_evts["scenario_id"] == "A3")]["latency_ms"].iloc[0])
        for c in configs
    ]
    a4_lat = [
        float(r3_evts[(r3_evts["config"] == c) & (r3_evts["scenario_id"] == "A4")]["latency_ms"].iloc[0])
        for c in configs
    ]
    med_lat = pd.to_numeric(r3_thr["latency_median_ms"]).tolist()

    x = np.arange(len(configs))
    fig, ax = plt.subplots(figsize=(9.5, 4.8))

    cmap = plt.colormaps["tab20c"]
    c_a3, c_a4, c_med = cmap(4), cmap(0), cmap(12)

    ax.plot(x, a3_lat, marker="o", linewidth=2.3, markersize=7, color=c_a3, label="A3 (High Reply Freq., ~6.0 pkt/s)")
    ax.plot(x, a4_lat, marker="s", linewidth=2.3, markersize=7, color=c_a4, label="A4 (Conflict + High Freq., ~7.8 pkt/s)")
    ax.plot(x, med_lat, marker="^", linewidth=2.0, linestyle="--", markersize=7, color=c_med, label="Median R3 Latency (n=2 detected)")

    for i in range(len(configs)):
        y_off_a3 = 12 if i != 5 else 14
        ax.annotate(
            f"{a3_lat[i]:.0f} ms",
            (x[i], a3_lat[i]),
            textcoords="offset points",
            xytext=(0, y_off_a3),
            ha="center",
            fontsize=8.8,
            color=c_a3,
            fontweight="bold",
        )
        ax.annotate(
            f"{a4_lat[i]:.0f} ms",
            (x[i], a4_lat[i]),
            textcoords="offset points",
            xytext=(0, -16),
            ha="center",
            fontsize=8.8,
            color=c_a4,
        )

    ax.set_xticks(x)
    ax.set_xticklabels(cfg_labels, fontsize=9.5)
    ax.set_ylim(-250, max(a3_lat) * 1.18)
    ax.set_ylabel("Detection Latency (ms)", fontweight="bold")
    ax.set_title(
        "R3 Detection Latency Across E1–E6 (Constant TP=2, FP=0, F1=0.67)",
        fontsize=12.5,
        fontweight="bold",
        pad=12,
    )
    ax.legend(loc="upper left", frameon=True, facecolor="white", edgecolor="#CBD5E1")
    sns.despine(ax=ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_threshold_raw_alerts(thr_df: pd.DataFrame, out_path: Path):
    """Figure 4 (standalone): Total raw R3 alerts across E1-E6 using Qualitative 'Set2'."""
    configs = ["E1", "E2", "E3", "E4", "E5", "E6"]
    cfg_labels = [
        "E1\n(N=3, 1s)",
        "E2\n(N=5, 1s)",
        "E3\n(N=5, 2s)",
        "E4\n(N=5, 5s)",
        "E5\n(N=10, 2s)",
        "E6\n(N=10, 5s)",
    ]

    r3_thr = thr_df[thr_df["rule"] == "R3"].set_index("config").loc[configs]
    raw_alerts = r3_thr["raw_alerts_total"].astype(int).tolist()

    x = np.arange(len(configs))
    fig, ax = plt.subplots(figsize=(9.5, 4.2))

    cmap = plt.colormaps["Set2"]
    bar_colors = [cmap(0) if r == 2 else cmap(1) for r in raw_alerts]

    bars = ax.bar(x, raw_alerts, width=0.48, color=bar_colors, edgecolor="#475569", linewidth=0.7, zorder=3)
    for bar, r in zip(bars, raw_alerts):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            r + 0.14,
            f"{r} alerts",
            ha="center",
            va="bottom",
            fontsize=9.5,
            fontweight="bold",
            color="#1E293B",
        )

    legend_handles = [
        Patch(facecolor=cmap(0), edgecolor="#475569", label="Single Alert per Burst (2 total)"),
        Patch(facecolor=cmap(1), edgecolor="#475569", label="Burst Re-Triggers in A3 (4 total)"),
    ]
    ax.legend(handles=legend_handles, loc="upper left", frameon=True, facecolor="white", edgecolor="#CBD5E1")

    ax.set_xticks(x)
    ax.set_xticklabels(cfg_labels, fontsize=9.5)
    ax.set_ylim(0, max(raw_alerts) + 1.6)
    ax.set_yticks(range(0, max(raw_alerts) + 2))
    ax.set_ylabel("Total Raw R3 Alerts", fontweight="bold")
    ax.set_title(
        "Total Raw R3 Alerts Across E1–E6\n(E2 & E5 Show Multiple Episode Re-Triggers During A3 Burst)",
        fontsize=12,
        fontweight="bold",
        pad=12,
    )
    sns.despine(ax=ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_outcome_matrix(events_df: pd.DataFrame, out_path: Path):
    """Figure 5 (standalone): Scenario x Rule outcome heatmap using Diverging 'coolwarm'."""
    scenarios = ["B1", "B2", "B3", "B4", "A1", "A2", "A3", "A4"]
    scenario_names = [
        "B1: Normal pings",
        "B2: Repeated pings",
        "B3: Gratuitous ARP",
        "B4: Legit MAC change",
        "A1: Mapping conflict",
        "A2: Unsolicited replies",
        "A3: High reply freq.",
        "A4: Conflict + high freq.",
    ]
    rule_cols = [
        ("R1", "BASE", "N/A", "R1"),
        ("R2-basic", "BASE", "R2-basic", "R2-basic"),
        ("R2-exempt", "BASE", "R2-exempt", "R2-exempt"),
        ("R3", "E2", "N/A", "R3 (E2)"),
        ("R4", "E2", "R2-basic", "R4 (E2)"),
    ]

    code_map = {"TN": 0, "TP": 1, "FN": 2, "FP": 3}
    mat = np.zeros((len(scenarios), len(rule_cols)), dtype=int)
    annot = np.empty((len(scenarios), len(rule_cols)), dtype=object)

    for j, (rule, cfg, r2m, _) in enumerate(rule_cols):
        sub = events_df[
            (events_df["rule"] == rule)
            & (events_df["config"] == cfg)
            & (events_df["r2_mode"].fillna("N/A") == r2m)
        ].set_index("scenario_id")
        for i, sid in enumerate(scenarios):
            row = sub.loc[sid]
            out = row["outcome"]
            raw = int(row["raw_alerts"])
            mat[i, j] = code_map[out]
            annot[i, j] = f"{out}\n({raw})"

    fig, ax = plt.subplots(figsize=(8.6, 5.6))

    cw = plt.colormaps["coolwarm"]
    c_tn = cw(0.50)
    c_tp = cw(0.22)
    c_fn = cw(0.75)
    c_fp = cw(0.92)
    cmap = ListedColormap([c_tn, c_tp, c_fn, c_fp])

    sns.heatmap(
        mat,
        ax=ax,
        cmap=cmap,
        vmin=0,
        vmax=3,
        cbar=False,
        annot=annot,
        fmt="",
        linewidths=1.2,
        linecolor="white",
        annot_kws={"fontsize": 9.5, "fontweight": "bold"},
    )
    for text, val in zip(ax.texts, mat.ravel()):
        text.set_color("white" if val == 3 else "#0F172A")

    ax.set_xticklabels([c[3] for c in rule_cols], fontsize=10, fontweight="bold")
    ax.set_yticklabels(scenario_names, rotation=0, fontsize=9.5)
    ax.axhline(4, color="#334155", linewidth=2.2)
    ax.set_title(
        "Event Outcomes & Raw Alert Counts (Benign B1–B4 vs. Abnormal A1–A4)",
        fontsize=12,
        fontweight="bold",
        pad=12,
    )

    legend_handles = [
        Patch(facecolor=c_tp, edgecolor="#CBD5E1", label="TP (Detected)"),
        Patch(facecolor=c_tn, edgecolor="#CBD5E1", label="TN (Quiet)"),
        Patch(facecolor=c_fn, edgecolor="#CBD5E1", label="FN (Missed)"),
        Patch(facecolor=c_fp, edgecolor="#CBD5E1", label="FP (False Alarm)"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="upper center",
        bbox_to_anchor=(0.5, -0.10),
        ncol=4,
        frameon=False,
        fontsize=9,
    )

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def plot_cofire_counts(cofire_df: pd.DataFrame, out_path: Path):
    """Figure 6 (standalone): R4 rule-pair co-fire counts using Qualitative 'tab20'."""
    row_cf = cofire_df[(cofire_df["config"] == "E2") & (cofire_df["r2_mode"] == "R2-basic")].iloc[0]
    pairs = ["R1 + R2", "R1 + R3", "R2 + R3"]
    counts = [int(row_cf["R1+R2"]), int(row_cf["R1+R3"]), int(row_cf["R2+R3"])]
    pair_notes = ["(A4 only)", "(A4 only)", "(A3 & A4)"]

    fig, ax = plt.subplots(figsize=(6.8, 4.6))

    cmap = plt.colormaps["tab20"]
    bar_colors = [cmap(0), cmap(2), cmap(4)]

    bars = ax.bar(pairs, counts, width=0.48, color=bar_colors, edgecolor="white", zorder=3)
    for bar, cnt, note in zip(bars, counts, pair_notes):
        ax.text(
            bar.get_x() + bar.get_width() / 2,
            cnt + 0.08,
            f"{cnt}\n{note}",
            ha="center",
            va="bottom",
            fontsize=9.8,
            fontweight="bold",
            color="#1E293B",
        )

    ax.set_ylim(0, max(counts) + 0.85)
    ax.set_yticks([0, 1, 2, 3])
    ax.set_ylabel("Co-Active Event Stretches", fontweight="bold")
    ax.set_title(
        "R4 Rule-Pair Co-Fire Counts (Consistent Across All E1–E6)",
        fontsize=12,
        fontweight="bold",
        pad=12,
    )
    sns.despine(ax=ax)

    fig.tight_layout()
    fig.savefig(out_path, dpi=300, bbox_inches="tight")
    plt.close(fig)


def main():
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    comp_df = pd.read_csv(RESULTS_DIR / "m4_rule_comparison.csv")
    thr_df = pd.read_csv(RESULTS_DIR / "m4_threshold_sensitivity.csv")
    events_df = pd.read_csv(RESULTS_DIR / "m4_latency_details.csv")
    cofire_df = pd.read_csv(RESULTS_DIR / "m4_cofire_summary.csv")

    plot_rule_performance(comp_df, FIG_DIR / "fig1_rule_performance.png")
    plot_detection_latency(events_df, FIG_DIR / "fig2_detection_latency.png")
    plot_threshold_latency(thr_df, events_df, FIG_DIR / "fig3_threshold_latency.png")
    plot_threshold_raw_alerts(thr_df, FIG_DIR / "fig4_threshold_raw_alerts.png")
    plot_outcome_matrix(events_df, FIG_DIR / "fig5_outcome_matrix.png")
    plot_cofire_counts(cofire_df, FIG_DIR / "fig6_cofire_counts.png")

    print(f"Saved 6 standalone figures to {FIG_DIR}:")
    for p in sorted(FIG_DIR.glob("*.png")):
        print(f"  - {p.name} ({p.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()