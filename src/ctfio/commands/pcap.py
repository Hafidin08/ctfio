"""`ctfio pcap` command - PCAP triage for top IP talkers and payload flag patterns."""

from __future__ import annotations

import logging
import warnings
from collections import Counter
from pathlib import Path
from typing import Any

from ctfio.output import (
    CYAN,
    log_blank,
    log_flag,
    log_header,
    log_info,
    log_kv,
    log_success,
    log_warn,
    style_dim,
)
from ctfio.utils import find_flags


def _load_scapy():
    """Import scapy components while suppressing noisy offline runtime warnings."""
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
    logging.getLogger("scapy.loading").setLevel(logging.ERROR)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from scapy.layers.inet import IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.packet import Raw
        from scapy.utils import PcapReader

    return PcapReader, IP, IPv6, TCP, UDP, Raw


def run_pcap(file_path: Path) -> dict[str, Any]:
    """Read a PCAP/PCAPNG file, show top 5 IP talkers, and search payloads on ports > 1024."""
    log_header("pcap")
    log_success(f"Capture: {file_path}", bold_message=True)

    PcapReader, IP, IPv6, TCP, UDP, Raw = _load_scapy()

    ip_counter: Counter[str] = Counter()
    flag_findings: list[dict[str, Any]] = []
    total_packets = 0

    with PcapReader(str(file_path)) as reader:
        for pkt_idx, pkt in enumerate(reader, start=1):
            total_packets += 1

            src_ip: str | None = None
            dst_ip: str | None = None
            if IP in pkt:
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
            elif IPv6 in pkt:
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)

            if src_ip:
                ip_counter[src_ip] += 1
            if dst_ip and dst_ip != src_ip:
                ip_counter[dst_ip] += 1

            proto: str | None = None
            sport: int | None = None
            dport: int | None = None
            payload_bytes = b""

            if TCP in pkt:
                proto = "TCP"
                sport = int(pkt[TCP].sport)
                dport = int(pkt[TCP].dport)
                if Raw in pkt:
                    payload_bytes = bytes(pkt[Raw].load)
                elif pkt[TCP].payload:
                    payload_bytes = bytes(pkt[TCP].payload)
            elif UDP in pkt:
                proto = "UDP"
                sport = int(pkt[UDP].sport)
                dport = int(pkt[UDP].dport)
                if Raw in pkt:
                    payload_bytes = bytes(pkt[Raw].load)
                elif pkt[UDP].payload:
                    payload_bytes = bytes(pkt[UDP].payload)

            if proto is None or sport is None or dport is None:
                continue

            if sport <= 1024 and dport <= 1024:
                continue

            if not payload_bytes:
                continue

            payload_text = payload_bytes.decode("utf-8", errors="ignore")
            flags = find_flags(payload_text)
            for flag in flags:
                finding = {
                    "packet_index": pkt_idx,
                    "protocol": proto,
                    "src_ip": src_ip or "unknown",
                    "src_port": sport,
                    "dst_ip": dst_ip or "unknown",
                    "dst_port": dport,
                    "flag": flag,
                }
                flag_findings.append(finding)

    log_kv("[?]", CYAN, "Packets", str(total_packets), indent=4)

    top_ips = [
        {"ip": ip, "packets": count} for ip, count in ip_counter.most_common(5)
    ]
    log_blank()
    if top_ips:
        log_success("Top 5 IP Talkers:", bold_message=True)
        for entry in top_ips:
            pkt_label = style_dim(f"({entry['packets']} packets)")
            log_info(f"Top IP: {entry['ip']:<16} {pkt_label}", indent=4)
    else:
        log_warn("No IP packets found in PCAP.", indent=4)

    log_blank()
    if flag_findings:
        for finding in flag_findings:
            log_flag(
                f"{finding['flag']}  "
                f"({finding['src_ip']}:{finding['src_port']} -> "
                f"{finding['dst_ip']}:{finding['dst_port']} [{finding['protocol']}], "
                f"pkt #{finding['packet_index']})"
            )
    else:
        log_info("No flag patterns found in payloads on ports > 1024.")

    return {
        "command": "pcap",
        "file": str(file_path),
        "total_packets": total_packets,
        "top_ips": top_ips,
        "flag_findings": flag_findings,
    }
