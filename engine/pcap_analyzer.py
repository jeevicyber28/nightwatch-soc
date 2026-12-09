from datetime import datetime, timezone
import re
import socket
import struct

from engine.ai_engine import shannon_entropy

SUSPICIOUS_WIRE_PORTS = {22, 23, 445, 1337, 3389, 4444, 5555, 6667, 8443}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ")


def _parse_dns_qname(dns_payload: bytes) -> str:
    """Safely parse QNAME labels from a raw DNS query frame without crashing on truncated offsets."""
    if len(dns_payload) < 13:
        return ""
    idx = 12
    labels = []
    for _ in range(20):
        if idx >= len(dns_payload):
            break
        ln = dns_payload[idx]
        if ln == 0:
            break
        if ln >= 64:  # compression pointer / invalid label length
            break
        idx += 1
        if idx + ln > len(dns_payload):
            break
        labels.append(dns_payload[idx : idx + ln].decode("ascii", errors="replace"))
        idx += ln
    return ".".join(labels)


def dissect_pcap_bytes(raw_bytes: bytes, max_packets: int = 1000) -> dict:
    """
    Pure-Python binary libpcap packet dissector (supports Ethernet II, Raw IPv4, IPv4, TCP, UDP, DNS, HTTP).
    Extracts wire packets, detects SYN port scans, HTTP exploit payloads, C2 beacon ports,
    and high-entropy DNS tunneling exfiltration queries without external native drivers.
    """
    if len(raw_bytes) < 24:
        raise ValueError("Invalid PCAP: buffer shorter than 24-byte global header")

    magic_le = struct.unpack("<I", raw_bytes[:4])[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
    else:
        magic_be = struct.unpack(">I", raw_bytes[:4])[0]
        if magic_be in (0xA1B2C3D4, 0xA1B23C4D):
            endian = ">"
        else:
            raise ValueError(f"Unsupported PCAP magic header: 0x{magic_le:08x}")

    _, ver_maj, ver_min, _, _, snaplen, link_type = struct.unpack(endian + "IHHiIII", raw_bytes[:24])

    offset = 24
    packets = []
    src_ports_scanned = {}
    proto_counts = {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0}
    findings = []
    generated_events = []

    while offset + 16 <= len(raw_bytes) and len(packets) < max_packets:
        ts_sec, ts_usec, incl_len, _ = struct.unpack(endian + "IIII", raw_bytes[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(raw_bytes):
            break
        pkt_data = raw_bytes[offset : offset + incl_len]
        offset += incl_len

        ts_iso = datetime.fromtimestamp(ts_sec, tz=timezone.utc).isoformat()
        ip_offset = None
        if link_type == 1 and len(pkt_data) >= 14:  # LINKTYPE_ETHERNET
            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            if eth_type == 0x8100 and len(pkt_data) >= 18:
                eth_type = struct.unpack("!H", pkt_data[16:18])[0]
                if eth_type == 0x0800:
                    ip_offset = 18
            elif eth_type == 0x0800:
                ip_offset = 14
        elif link_type == 101:  # LINKTYPE_RAW
            ip_offset = 0
        elif link_type == 113 and len(pkt_data) >= 16:  # LINKTYPE_LINUX_SLL
            if struct.unpack("!H", pkt_data[14:16])[0] == 0x0800:
                ip_offset = 16

        if ip_offset is None or len(pkt_data) < ip_offset + 20:
            proto_counts["OTHER"] += 1
            continue

        ver_ihl = pkt_data[ip_offset]
        if (ver_ihl >> 4) != 4:
            proto_counts["OTHER"] += 1
            continue
        ihl = (ver_ihl & 0x0F) * 4
        if len(pkt_data) < ip_offset + ihl:
            continue

        proto = pkt_data[ip_offset + 9]
        src_ip = socket.inet_ntoa(pkt_data[ip_offset + 12 : ip_offset + 16])
        dst_ip = socket.inet_ntoa(pkt_data[ip_offset + 16 : ip_offset + 20])
        l4 = pkt_data[ip_offset + ihl :]

        sport, dport = None, None
        app_proto = "IP"
        summary = f"IPv4 {src_ip} -> {dst_ip}"
        flagged_reason = None

        if proto == 6 and len(l4) >= 20:
            proto_counts["TCP"] += 1
            sport, dport, _, _, off_flags = struct.unpack("!HHIIH", l4[:14])
            data_off = ((off_flags >> 12) & 0xF) * 4
            flags = off_flags & 0x3F
            syn_only = (flags & 0x02) and not (flags & 0x10)
            app_payload = l4[data_off:] if data_off <= len(l4) else b""
            app_proto = "HTTP" if app_payload.startswith(HTTP_METHODS) else "TCP"
            summary = f"{app_proto} {src_ip}:{sport} -> {dst_ip}:{dport} (flags=0x{flags:02x}, {len(app_payload)}B)"

            if syn_only:
                src_ports_scanned.setdefault(src_ip, set()).add(dport)

            if dport in SUSPICIOUS_WIRE_PORTS or sport in SUSPICIOUS_WIRE_PORTS:
                flagged_reason = f"Wire connection over sensitive/C2 port {dport if dport in SUSPICIOUS_WIRE_PORTS else sport}"

            if app_payload.startswith(HTTP_METHODS):
                text_pay = app_payload.decode("utf-8", errors="replace").splitlines()[0][:240]
                summary = f"HTTP {src_ip} -> {dst_ip}:{dport} {text_pay}"
                generated_events.append(
                    {
                        "timestamp": ts_iso,
                        "source_ip": src_ip,
                        "destination_ip": dst_ip,
                        "hostname": f"PCAP-{dst_ip}",
                        "event_type": "web_request",
                        "action": "observed",
                        "severity": "HIGH" if re.search(r"(union\s+select|or\s+1=1|\.\./|<script)", text_pay, re.I) else "LOW",
                        "port": dport,
                        "message": f"[PCAP HTTP] {text_pay}",
                        "collector": "pcap_wire",
                    }
                )
        elif proto == 17 and len(l4) >= 8:
            proto_counts["UDP"] += 1
            sport, dport, _ = struct.unpack("!HHH", l4[:6])
            udp_pay = l4[8:]
            app_proto = "DNS" if dport == 53 or sport == 53 else "UDP"
            summary = f"{app_proto} {src_ip}:{sport} -> {dst_ip}:{dport}"
            if app_proto == "DNS" and len(udp_pay) >= 12:
                qname = _parse_dns_qname(udp_pay)
                if qname:
                    first_label = qname.split(".")[0]
                    ent = shannon_entropy(first_label)
                    summary = f"DNS Query {src_ip} -> {qname} (entropy={ent})"
                    is_tunnel = len(first_label) >= 24 and ent >= 3.8
                    if is_tunnel:
                        flagged_reason = f"High-entropy DNS tunneling label ({len(first_label)} chars, {ent} bits): {qname}"
                        findings.append({"type": "DNS Tunneling", "severity": "HIGH", "source_ip": src_ip, "detail": flagged_reason})
                    generated_events.append(
                        {
                            "timestamp": ts_iso,
                            "source_ip": src_ip,
                            "destination_ip": dst_ip,
                            "hostname": f"PCAP-DNS-{dst_ip}",
                            "event_type": "network_connection",
                            "action": "observed",
                            "severity": "HIGH" if is_tunnel else "LOW",
                            "port": 53,
                            "message": f"[PCAP DNS] query={qname} entropy={ent}",
                            "collector": "pcap_wire",
                        }
                    )
        elif proto == 1:
            proto_counts["ICMP"] += 1
            app_proto = "ICMP"
            summary = f"ICMP {src_ip} -> {dst_ip}"
        else:
            proto_counts["OTHER"] += 1

        if flagged_reason and app_proto not in ("DNS", "HTTP"):
            generated_events.append(
                {
                    "timestamp": ts_iso,
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "hostname": f"PCAP-{dst_ip}",
                    "event_type": "network_connection",
                    "action": "observed",
                    "severity": "MEDIUM",
                    "port": dport or sport,
                    "message": f"[PCAP Wire] {summary} ({flagged_reason})",
                    "collector": "pcap_wire",
                }
            )

        packets.append(
            {
                "timestamp": ts_iso,
                "protocol": app_proto,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "sport": sport,
                "dport": dport,
                "length": incl_len,
                "summary": summary,
            }
        )

    # Detect SYN port scans across distinct destination ports
    for sip, pset in src_ports_scanned.items():
        if len(pset) >= 8:
            msg = f"SYN Port Scan detected in PCAP: {sip} probed {len(pset)} distinct ports ({sorted(pset)[:10]})"
            findings.append({"type": "SYN Port Scan", "severity": "HIGH", "source_ip": sip, "detail": msg})
            for p in sorted(pset)[:8]:
                generated_events.append(
                    {
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "source_ip": sip,
                        "destination_ip": "10.24.1.10",
                        "hostname": "PCAP-SENSOR",
                        "event_type": "network_connection",
                        "action": "syn_probe",
                        "severity": "MEDIUM",
                        "port": p,
                        "message": f"[PCAP SYN Scan] {sip} -> port {p}",
                        "collector": "pcap_wire",
                    }
                )

    return {
        "pcap_version": f"{ver_maj}.{ver_min}",
        "link_type": link_type,
        "packet_count": len(packets),
        "protocol_breakdown": proto_counts,
        "findings": findings,
        "packets": packets[:100],
        "events": generated_events,
    }


def _wrap_eth_ipv4(src_ip: str, dst_ip: str, proto: int, l4_bytes: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    total_len = 20 + len(l4_bytes)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        0,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + l4_bytes


def _tcp_segment(sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    hdr = struct.pack("!HHIIHHHH", sport, dport, 1000, 0, (5 << 12) | flags, 8192, 0, 0)
    return hdr + payload


def _udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    hdr = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return hdr + payload


def _dns_query_packet(domain: str) -> bytes:
    dns_hdr = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.split(".")) + b"\x00"
    return dns_hdr + qname + struct.pack("!HH", 16, 1)


def build_sample_attack_pcap() -> bytes:
    """Create a genuine binary libpcap capture containing normal HTTP + SQLi + DNS tunneling + 9-port SYN scan."""
    frames = []
    now_sec = int(datetime.now(timezone.utc).timestamp())

    # 1. Benign HTTP baseline packet
    frames.append(_wrap_eth_ipv4("10.24.1.15", "10.24.1.21", 6, _tcp_segment(52010, 80, 0x18, b"GET /health HTTP/1.1\r\nHost: web-01\r\n\r\n")))
    # 2. HTTP SQL Injection payload from Tor node
    frames.append(_wrap_eth_ipv4("185.220.101.4", "10.24.1.21", 6, _tcp_segment(49152, 80, 0x18, b"GET /search?q=1 UNION SELECT password FROM users HTTP/1.1\r\nHost: web-01\r\n\r\n")))
    # 3. High-entropy DNS Tunneling C2 exfil query
    frames.append(_wrap_eth_ipv4("10.24.5.77", "10.24.1.2", 17, _udp_datagram(53120, 53, _dns_query_packet("9xK7mP2qL8vR4tB1zF6wN3cM5hJ0sD9yT2aE4uI.c2-tunnel.example"))))
    # 4. 9-port SYN port scan
    for dport in (21, 22, 23, 80, 443, 445, 3306, 3389, 4444):
        frames.append(_wrap_eth_ipv4("198.51.100.77", "10.24.1.10", 6, _tcp_segment(40000 + dport, dport, 0x02)))

    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for i, frame in enumerate(frames):
        out.extend(struct.pack("<IIII", now_sec + i, 1000 * i, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)
