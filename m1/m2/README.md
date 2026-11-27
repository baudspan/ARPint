# M2 — Packet Parser & Baseline

Parses the ARP PCAPs from M1, builds the legitimate IP–MAC baseline,
and runs two detection rules: R1 (mapping-change) and R2 (unsolicited-reply).

## Setup

    python -m venv .venv
    .venv\Scripts\activate
    pip install -r requirements.txt

(On Windows, use `python`, not `python3` — `python3` may resolve to a
different interpreter than the one `pip` installs into.)

## Input

Expects PCAPs in `../captures/benign/` and `../captures/abnormal/`
(relative to this folder), following the M1 folder structure:

    captures/
    ├── benign/    (B1-B4)
    └── abnormal/  (A1-A4)

## Run

    python parser.py

## Output (written to `output/`)

- `parsed_packets.csv` — every ARP packet across all 8 PCAPs:
  file, timestamp, opcode, sender IP, sender MAC, target IP, target MAC.
- `baseline.csv` — legitimate IP → MAC mapping, built from benign
  traffic only (first-seen MAC per IP; ARP probes from `0.0.0.0`
  are excluded).
- `r1_alerts.csv` — mapping-change alerts. State resets at the start
  of each file (each PCAP is treated as an independent experiment,
  not one continuous capture), so a change in one file doesn't bleed
  into the next.
- `r2_alerts.csv` — unsolicited-reply alerts: an ARP reply with no
  matching prior request in that same file.

## Expected results on our dataset

- R1: 3 alerts — B4 (legitimate MAC change, a **known false positive**
  by ground truth, but correct rule behavior), A1 and A4 (injected
  mapping conflicts).
- R2: 205 alerts, all from A2/A3/A4, none from benign files.

## Notes for Member 3 / Member 4

- `parsed_packets.csv` is the clean field extraction to build R3/R4 on.
- Ground truth should be tracked **per file** (the `file` column),
  since each PCAP is one labeled experiment (see the `captures/`
  split into `benign/` and `abnormal/`).
- B4's R1 alert is intentionally a false positive for precision/recall
  purposes — it tests whether the rule over-flags legitimate changes.