# Member 3 — R3 ARP reply-frequency detection

This is the completed R3 handoff, run against the supplied `ARPint-main`-matching corpus. It is a passive detector: it counts only ARP replies (`opcode == 2`) per ARP sender MAC in a sliding window and raises one alert when the count reaches `N`.

## Run

```powershell
cd ARP_Member3_R3_R4
python -m unittest discover -s tests -v
python scripts/run_r3_experiment.py
python scripts/run_r4_experiment.py
```

No packages are required. `src/pcap_loader.py` reads the supplied classic-PCAP files using the Python standard library; it is intentionally independent of Scapy.

## Folder layout

```
ARP_Member3_R3_R4/
├── src/       # R3, R4, and the R1/R2 compatibility adapters
├── scripts/   # corpus experiment runners
├── tests/     # unit and corpus regression tests
├── data/      # supplied ARPint captures and labels
└── results/   # generated R3/R4 CSV outputs
```

## Correct R3 behaviour

- Separate sliding windows are maintained per source MAC (case-insensitive).
- The active window is `now - T < timestamp <= now`; the oldest edge is excluded.
- An alert fires at `count >= N`, once per burst. A new burst can alert after its count has dropped below `N`.
- Requests are ignored. The alert is an anomaly indicator, not proof of malicious activity.
- Batch input is timestamp-sorted; an out-of-order streaming packet is rejected.

## Corpus-specific threshold sweep

`run_r3_experiment.py` implements the six configurations specified in the project brief: E1 `(3,1s)`, E2 `(5,1s)`, E3 `(5,2s)`, E4 `(5,5s)`, E5 `(10,2s)`, and E6 `(10,5s)`.

R3 performance metrics score B1–B4 plus the R3-targeted attacks A3 and A4. A1 and A2 remain in the output but are `OUT_OF_SCOPE`, because they were designed for R1 and R2—not because their labels have been changed. This avoids calling an R3 non-alert a false negative for an attack type it was never intended to detect.

The runner writes:

- `results/r3_alerts.csv` — every R3 alert, including source, count and timestamp.
- `results/r3_event_outcomes.csv` — each labelled capture, its peak, alert status, outcome and R3 threshold-crossing delay.
- `results/r3_summary.csv` — TP, FP, TN, FN, precision, recall, FPR and F1 per configuration.

The exported R3 threshold-crossing delay is reproducible from the PCAP: first R3 alert minus the first reply in that alert's qualifying sliding window. It is not the formal detection latency because the labels identify run starts, not precise attack intervals (and A3 contains pre-burst traffic). For the final team report, calculate formal latency from Member 1's independently recorded generator-event start.

## Files

- `detection_rules.py`: reusable `ReplyFrequencyDetector` implementation.
- `pcap_loader.py`: classic-PCAP ARP parser, using the ARP sender MAC by default.
- `test_detection.py`: unit tests for the R3 logic.
- `captures/`: supplied ARPint corpus and labels, retained so the experiment is reproducible.

## R4 combined rule

`combined_rule.py` implements R4 correctly as a combination of R1, R2 and R3 alerts—not as a second packet parser. It alerts only when at least two different rules fire for the same source MAC in the shared five-second window, with one R4 alert per episode. It also reports R1+R2, R1+R3 and R2+R3 co-fire counts.

`run_r4_experiment.py` uses the independent `captures/ip_mac.csv` mapping as the R1 baseline and evaluates both R2-basic and R2-exempt modes over E1–E6. A4 is the dedicated R4 scenario; A1–A3 are exported as cross-trigger evidence but excluded from R4 recall. The results are written to `results/r4_event_outcomes.csv`, `results/r4_alerts.csv`, `results/r4_cofire.csv` and `results/r4_summary.csv`.

`reference_rules.py` supplies minimal R1/R2 adapters until Member 2's implementation is merged. Their emitted alert contract is `rule`, `timestamp`, `src_mac`, and `src_ip`; replace the adapters with Member 2's version without changing `combined_rule.py`.
