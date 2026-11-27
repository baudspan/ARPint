"""
sim_scenarios.py - SIMULATED packets for scenarios B1-B4 and A1-A4.

NOT real traffic. The abnormal scenarios (A1-A4) follow the generation targets
in the project plan; no real abnormal capture exists yet. The benign ones copy
the shape of Member 1's real captures (B2/B3 = gratuitous packets from the
gateway IP) but B4 here ALSO includes a reply to every request, because the
real B4 files contain requests only and so cannot exercise R3.

Addresses are the plan's illustrative ones. Small seeded timing jitter
(+/-10 % of each gap) makes the five repetitions differ.
Each builder returns (packets, event_start) where event_start is the timestamp
of the first packet of the scenario's signature (used for latency).
"""

import random

GW = ("192.168.10.1", "AA:AA:AA:AA:AA:01")
UB = ("192.168.10.10", "AA:AA:AA:AA:AA:10")
PEER = ("192.168.10.30", "AA:AA:AA:AA:AA:30")
ATT = ("192.168.10.1", "BB:BB:BB:BB:BB:02")        # attacker MAC claiming the gateway IP
NEW_GW = ("192.168.10.1", "02:00:00:00:10:01")     # legitimate replacement gateway
ZERO, BCAST = "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"

BASELINE = {GW[0]: GW[1], UB[0]: UB[1], PEER[0]: PEER[1]}


def _pkt(t, src, dst_ip, dst_mac, opcode):
    return {"timestamp": round(t, 6), "src_ip": src[0], "src_mac": src[1],
            "dst_ip": dst_ip, "dst_mac": dst_mac, "opcode": opcode}


def _gap(rng, gap):
    return gap * (1 + rng.uniform(-0.1, 0.1))


def _request_reply(t, asker, answerer, delay=0.002):
    return [_pkt(t, asker, answerer[0], ZERO, 1),
            _pkt(t + delay, answerer, asker[0], asker[1], 2)]


def b1(rng):
    pk, t = [], 0.0
    for _ in range(3):
        pk += _request_reply(t, UB, GW)
        t += _gap(rng, 2.0)
    return pk, 0.0


def b2(rng):
    # Gratuitous REPLY from the gateway with its own MAC (like the real b2-*-reply files).
    # The gratuitous request form is covered by the real captures (b2-*-request files);
    # putting both in one run would let the request "solicit" the reply.
    t = _gap(rng, 1.0)
    return [_pkt(t, GW, GW[0], BCAST, 2)], t


def b3(rng):
    t = _gap(rng, 1.0)
    pk = [_pkt(t, NEW_GW, NEW_GW[0], BCAST, 2)]                # new MAC announces itself
    t2 = t + _gap(rng, 2.0)
    pk += _request_reply(t2, UB, NEW_GW)                       # then answers normally
    return pk, t


def b4(rng):
    pk, t = [], 0.0
    for _ in range(10):
        pk += _request_reply(t, UB, GW)
        t += _gap(rng, 1.0)
    return pk, 0.0


def a1(rng):
    t = _gap(rng, 1.0)
    return [_pkt(t, ATT, ATT[0], BCAST, 2)], t                 # one conflicting announcement


def _flood(t0, count, interval, rng):
    return [_pkt(t0 + i * _gap(rng, interval), ATT, UB[0], UB[1], 2) for i in range(count)]


def a2(rng):
    t = _gap(rng, 1.0)
    return _flood(t, 10, 1.0, rng), t                          # ~1 reply/s for 10 s


def a3(rng):
    t = _gap(rng, 1.0)
    return _flood(t, 40, 0.05, rng), t                         # ~20 replies/s for 2 s


def a4(rng):
    t = _gap(rng, 1.0)
    pk = [_pkt(t, ATT, ATT[0], BCAST, 2)]                      # A1-style announcement
    t2 = t + 3.0
    pk += _flood(t2, 10, 1.0, rng)                             # then A2-style trickle
    t3 = t2 + 13.0
    pk += _flood(t3, 40, 0.05, rng)                            # then A3-style burst
    return pk, t


SCENARIOS = [("B1", "benign", b1), ("B2", "benign", b2), ("B3", "benign", b3),
             ("B4", "benign", b4), ("A1", "abnormal", a1), ("A2", "abnormal", a2),
             ("A3", "abnormal", a3), ("A4", "abnormal", a4)]


def build(scenario_id, repetition):
    """Return (packets, event_start) for one scenario and repetition (seeded)."""
    for sid, _, fn in SCENARIOS:
        if sid == scenario_id:
            return fn(random.Random(f"{sid}-{repetition}"))
    raise ValueError(f"unknown scenario {scenario_id}")
