"""
pcap_loader.py - turns a classic .pcap file into R3-ready packet dictionaries.

This is a small stand-in for Member 2's Scapy parser, written with the Python
standard library only. detection_rules.py does NOT import this file: R3 stays
independent of how packets are obtained.

Each ARP packet becomes:
    timestamp : capture time in seconds since 1970 (float)
    src_ip    : ARP sender IP address
    src_mac   : sender MAC (see mac_source below), upper-case
    dst_ip    : ARP target IP address
    dst_mac   : ARP target MAC address
    opcode    : 1 = request, 2 = reply
    eth_src   : Ethernet-header source MAC (extra field, ignored by R3)

mac_source decides what "src_mac" means:
    "arp"      (default) the ARP sender hardware address inside the ARP payload
    "ethernet" the source MAC of the Ethernet frame header
On normal traffic the two are identical. Some of the handoff captures have an
Ethernet source of 00:00:00:00:00:00, so "arp" is the safer default.

Only classic pcap (not pcapng) with Ethernet frames is supported. Non-ARP
frames are skipped.
"""

import struct

ETHERTYPE_ARP = 0x0806
_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),   # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),   # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),   # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),   # big-endian, nanoseconds
}
_LINKTYPE_ETHERNET = 1


def _mac(raw):
    return ":".join(f"{b:02X}" for b in raw)


def _ip(raw):
    return ".".join(str(b) for b in raw)


def load_pcap(path, mac_source="arp"):
    """Read a .pcap file and return a list of ARP packet dictionaries."""
    if mac_source not in ("arp", "ethernet"):
        raise ValueError("mac_source must be 'arp' or 'ethernet'")
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError(f"{path}: too short to be a pcap file")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        raise ValueError(f"{path}: this is pcapng; save it as classic pcap "
                         "(Wireshark: File > Save As > 'Wireshark/tcpdump - pcap')")
    if data[:4] not in _MAGIC:
        raise ValueError(f"{path}: not a pcap file")
    endian, tick = _MAGIC[data[:4]]
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    if linktype != _LINKTYPE_ETHERNET:
        raise ValueError(f"{path}: unsupported link type {linktype} (need Ethernet = 1)")

    packets = []
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError(f"{path}: truncated packet header")
        seconds, fraction, captured_len, _ = struct.unpack(endian + "IIII", data[offset:offset + 16])
        offset += 16
        frame = data[offset:offset + captured_len]
        if len(frame) < captured_len:
            raise ValueError(f"{path}: truncated packet data")
        offset += captured_len

        if len(frame) < 42 or struct.unpack(">H", frame[12:14])[0] != ETHERTYPE_ARP:
            continue                                  # not a full ARP frame
        htype, ptype, hlen, plen, opcode = struct.unpack(">HHBBH", frame[14:22])
        if (htype, ptype, hlen, plen) != (1, 0x0800, 6, 4):
            continue                                  # not Ethernet/IPv4 ARP
        eth_src = _mac(frame[6:12])
        arp_sender_mac = _mac(frame[22:28])
        packets.append({
            "timestamp": seconds + fraction * tick,
            "src_ip": _ip(frame[28:32]),
            "src_mac": arp_sender_mac if mac_source == "arp" else eth_src,
            "dst_ip": _ip(frame[38:42]),
            "dst_mac": _mac(frame[32:38]),
            "opcode": opcode,
            "eth_src": eth_src,
        })
    return packets
