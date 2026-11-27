"""
pipeline.py - runs R1, R2, R3 on packets and feeds their alerts to R4.

R1 and R2 come from m2_adapter.py (wrapping Member 2's parser.py logic);
R3 is detection_rules.ReplyFrequencyDetector; R4 is combined_rule.CombinedDetector.
Packets are sorted by timestamp first (stable), and each packet goes to every
rule before the next packet, so the alerts reach R4 in time order.
"""

from combined_rule import CombinedDetector
from detection_rules import ReplyFrequencyDetector
from m2_adapter import MappingChangeDetector, UnsolicitedReplyDetector


def run_rules(packets, baseline, threshold, time_window, r2_exempt=False,
              r4_window=5.0, r2_request_window=5.0, context="src_mac"):
    r1 = MappingChangeDetector(baseline)
    r2 = UnsolicitedReplyDetector(r2_request_window, exempt_gratuitous=r2_exempt)
    r3 = ReplyFrequencyDetector(threshold=threshold, time_window=time_window)
    r4 = CombinedDetector(window=r4_window, context=context)
    out = {"R1": [], "R2": [], "R3": [], "R4": []}
    for p in sorted(packets, key=lambda x: float(x["timestamp"])):
        for rule, det in (("R1", r1), ("R2", r2), ("R3", r3)):
            alert = det.process_packet(p)
            if alert is None:
                continue
            out[rule].append(alert)
            r4_alert = r4.process_alert(alert)
            if r4_alert is not None:
                out["R4"].append(r4_alert)
    out["cofire"] = r4.cofire_summary()
    return out
