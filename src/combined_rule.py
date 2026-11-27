"""
combined_rule.py - R4: combined detection (at least two of R1, R2, R3).

R4 does not look at packets. It consumes the ALERTS produced by R1, R2 and R3
and raises its own alert when at least `min_rules` (default 2) DIFFERENT rules
have fired for the same context inside one common observation window.

Alert contract (what R4 needs from R1/R2/R3, so Member 2's rules plug in as is):
    rule      : "R1", "R2" or "R3"
    timestamp : packet timestamp that triggered the alert (seconds, float)
    src_mac   : sender MAC of the offending packet   (context key, default)
    src_ip    : sender IP of the offending packet    (context key if context="src_ip")
R3's alerts already have this shape.

Context ("same relevant source"): alerts are only combined when they share the
same context key, so unrelated alerts from different devices never merge.
    context="src_mac" (default)  e.g. attacker MAC that spoofs the gateway IP
    context="src_ip"             alternative if the team prefers IP as the key

Window rule (same convention as R3): a rule's alert at time t is "active" at
time `now` if  now - window < t <= now. The oldest edge is EXCLUSIVE.

Alert condition: number of distinct active rules for the context >= min_rules.

Deduplication: one R4 alert per episode per context. The episode ends when the
active-rule count drops below min_rules (checked lazily at the next alert for
that context). A later, separate episode alerts again.

Co-fire statistics: every time a rule pair (R1+R2, R1+R3, R2+R3) becomes
active together in a context, that pair's counter goes up once; it can count
again only after the pair has stopped being active. This is independent of
whether R4 itself alerts, so it also works with min_rules=3.

Ordering: process_alerts(list) sorts a batch by timestamp (stable).
process_alert(one) raises ValueError for an alert older than one already seen.
"""

from itertools import combinations

KNOWN_RULES = ("R1", "R2", "R3")
PAIRS = tuple(combinations(KNOWN_RULES, 2))          # (R1,R2) (R1,R3) (R2,R3)
CONTEXTS = ("src_mac", "src_ip")


def pair_label(pair):
    return "+".join(pair)


class CombinedDetector:
    def __init__(self, window=5.0, min_rules=2, context="src_mac"):
        if (isinstance(window, bool) or not isinstance(window, (int, float))
                or window <= 0):
            raise ValueError("window must be a positive number")
        if (isinstance(min_rules, bool) or not isinstance(min_rules, int)
                or not 2 <= min_rules <= len(KNOWN_RULES)):
            raise ValueError("min_rules must be an integer from 2 to 3")
        if context not in CONTEXTS:
            raise ValueError(f"context must be one of {CONTEXTS}")
        self.window = window
        self.min_rules = min_rules
        self.context = context
        self._last = {}            # ctx -> {rule: (timestamp, alert)} for active rules
        self._alerting = {}        # ctx -> True while inside an R4 episode
        self._pair_active = {}     # (ctx, pair) -> True while the pair is co-active
        self._latest_timestamp = None
        self.pair_counts = {pair: 0 for pair in PAIRS}
        self.rule_counts = {rule: 0 for rule in KNOWN_RULES}
        self.alerts_seen = 0

    # ---------- validation ----------
    def _parse(self, alert):
        """Check an input alert and return (timestamp, rule, context_key)."""
        if not isinstance(alert, dict):
            raise ValueError("alert must be a dictionary")
        missing = [f for f in ("rule", "timestamp", self.context)
                   if alert.get(f) is None]
        if missing:
            raise ValueError(f"alert is missing field(s): {missing}")
        rule = str(alert["rule"]).strip().upper()
        if rule not in KNOWN_RULES:
            raise ValueError(f"unknown rule {alert['rule']!r}; expected one of {KNOWN_RULES}")
        try:
            timestamp = float(alert["timestamp"])
        except (TypeError, ValueError):
            raise ValueError("timestamp must be a number")
        key = str(alert[self.context]).strip().upper()
        if not key:
            raise ValueError(f"{self.context} must not be empty")
        return timestamp, rule, key

    # ---------- main logic ----------
    def process_alert(self, alert):
        """Process ONE rule alert. Returns an R4 alert dict, or None."""
        timestamp, rule, key = self._parse(alert)
        if self._latest_timestamp is not None and timestamp < self._latest_timestamp:
            raise ValueError(
                f"out-of-order alert: {timestamp} is older than {self._latest_timestamp}. "
                "Use process_alerts() to sort a batch first."
            )
        self._latest_timestamp = timestamp
        self.alerts_seen += 1
        self.rule_counts[rule] += 1

        active = self._last.setdefault(key, {})

        # 1. Expire alerts that left the window (oldest edge exclusive).
        cutoff = timestamp - self.window
        for old_rule in [r for r, (t, _) in active.items() if t <= cutoff]:
            del active[old_rule]
        for pair in PAIRS:
            if not (pair[0] in active and pair[1] in active):
                self._pair_active[(key, pair)] = False
        if len(active) < self.min_rules:
            self._alerting[key] = False

        # 2. Record this alert (a repeat from the same rule just refreshes it).
        active[rule] = (timestamp, alert)

        # 3. Pair co-fire statistics (once per co-active stretch).
        for pair in PAIRS:
            if pair[0] in active and pair[1] in active \
                    and not self._pair_active.get((key, pair), False):
                self._pair_active[(key, pair)] = True
                self.pair_counts[pair] += 1

        # 4. Decide whether R4 alerts.
        if len(active) >= self.min_rules and not self._alerting.get(key, False):
            self._alerting[key] = True
            rules = sorted(active)
            return {
                "rule": "R4",
                "status": "SUSPICIOUS",
                "context": self.context,
                self.context: key,
                "rules": rules,
                "rule_timestamps": {r: active[r][0] for r in rules},
                "first_rule_timestamp": min(active[r][0] for r in rules),
                "window": self.window,
                "timestamp": timestamp,         # the alert that completed the combination
                "message": f"Combined ARP anomaly: {' + '.join(rules)} within {self.window} s",
            }
        return None

    def process_alerts(self, alerts):
        """Process a batch (any order). Sorts by timestamp, returns R4 alerts."""
        for alert in alerts:                    # validate everything before sorting
            self._parse(alert)
        ordered = sorted(alerts, key=lambda a: float(a["timestamp"]))
        out = []
        for alert in ordered:
            r4 = self.process_alert(alert)
            if r4 is not None:
                out.append(r4)
        return out

    def cofire_summary(self):
        """Pair co-fire counts plus per-rule alert counts, ready for a table."""
        return {
            "pairs": {pair_label(p): n for p, n in self.pair_counts.items()},
            "rule_alerts": dict(self.rule_counts),
        }
