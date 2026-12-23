from collections import Counter, defaultdict
from statistics import mean, pstdev
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, DNS, DNSQR, Raw
import hashlib
import math
import os

def _ip_hash(value):
    return "host-" + hashlib.sha256(value.encode()).hexdigest()[:8]

def _safe_ip(value, anonymize):
    return _ip_hash(value) if anonymize else value

def _get_ip_pair(pkt):
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    return None, None

def analyze_pcap(path, anonymize=True):
    packets = rdpcap(path)
    flows = {}
    conversations = Counter()
    ports = Counter()
    talkers = Counter()
    dns_queries = []
    events = []
    tcp_syn = Counter()
    tcp_ack = Counter()
    tcp_rst = Counter()
    timestamps = []
    total_bytes = 0
    protocols = Counter()
    http_hosts = Counter()
    tls_sni = Counter()

    for pkt in packets:
        if not pkt.haslayer(IP) and not pkt.haslayer(IPv6):
            continue
        src, dst = _get_ip_pair(pkt)
        if not src or not dst:
            continue
        ts = float(pkt.time)
        size = len(pkt)
        total_bytes += size
        timestamps.append(ts)
        talkers[_safe_ip(src, anonymize)] += size
        proto = "OTHER"
        sport = dport = 0
        if TCP in pkt:
            proto = "TCP"
            sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)
            flags = int(pkt[TCP].flags)
            if flags & 0x02 and not flags & 0x10:
                tcp_syn[_safe_ip(dst, anonymize)] += 1
            if flags & 0x10:
                tcp_ack[_safe_ip(src, anonymize)] += 1
            if flags & 0x04:
                tcp_rst[_safe_ip(src, anonymize)] += 1
            if dport in (80, 8080) or sport in (80, 8080):
                raw = bytes(pkt[Raw].load) if Raw in pkt else b""
                if raw.startswith((b"GET ", b"POST ", b"HEAD ", b"PUT ")):
                    try:
                        first = raw.split(b"\r\n", 1)[0].decode("latin1", "ignore")
                        host = next((x.split(b":",1)[1].strip().decode("latin1","ignore")
                                     for x in raw.split(b"\r\n") if x.lower().startswith(b"host:")), "unknown")
                        http_hosts[host[:120]] += 1
                        events.append({"severity":"medium","type":"Cleartext HTTP",
                                       "detail":f"HTTP request observed to host {host[:120]}",
                                       "evidence":"HTTP request headers are unencrypted."})
                    except Exception:
                        pass
            if dport == 443 and Raw in pkt:
                # TLS SNI extraction is deliberately best-effort; full TLS parsing is not assumed.
                payload = bytes(pkt[Raw].load)
                marker = b"\x00\x00"
                pos = payload.find(marker)
                if pos > 0 and len(payload) > pos + 5:
                    pass
        elif UDP in pkt:
            proto = "UDP"
            sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
        elif pkt.haslayer("ICMP"):
            proto = "ICMP"
        protocols[proto] += 1
        if sport:
            ports[f"{proto}/{sport}"] += 1
        if dport:
            ports[f"{proto}/{dport}"] += 1
        conversations[( _safe_ip(src, anonymize), _safe_ip(dst, anonymize), proto)] += 1
        key = (_safe_ip(src, anonymize), _safe_ip(dst, anonymize), sport, dport, proto)
        if key not in flows:
            flows[key] = {"packets":0,"bytes":0,"first_seen":ts,"last_seen":ts}
        flows[key]["packets"] += 1
        flows[key]["bytes"] += size
        flows[key]["last_seen"] = ts

        if DNS in pkt and pkt[DNS].qd and DNSQR in pkt:
            try:
                qname = pkt[DNSQR].qname.decode("utf-8", "ignore").rstrip(".")
                dns_queries.append({"query":qname,"source":_safe_ip(src, anonymize),"time":ts})
            except Exception:
                pass

    findings = list(events)
    # Port scan heuristic: one source reaching >= 15 distinct destination ports is suspicious.
    dst_ports_by_src = defaultdict(set)
    syn_by_src_dst = defaultdict(set)
    for key, val in flows.items():
        src, dst, sport, dport, proto = key
        if proto == "TCP":
            dst_ports_by_src[src].add((dst, dport))
            syn_by_src_dst[src].add(dst)
    for src, targets in dst_ports_by_src.items():
        unique_ports = len({p for _, p in targets})
        if unique_ports >= 15:
            findings.append({"severity":"high","type":"Possible port scan",
                "detail":f"{src} contacted {unique_ports} distinct TCP destination ports.",
                "evidence":"Threshold heuristic: at least 15 distinct destination ports."})

    # SYN concentration: high SYN count to a single destination can indicate probing/flooding.
    for dst, count in tcp_syn.items():
        if count >= 100:
            findings.append({"severity":"high","type":"High SYN volume",
                "detail":f"{dst} received {count} TCP SYN packets.",
                "evidence":"Threshold heuristic: 100 or more SYN packets in this capture."})

    # DNS label entropy / length heuristic for possible tunneling or generated domains.
    for item in dns_queries:
        labels = item["query"].split(".")
        longest = max((len(x) for x in labels), default=0)
        if longest >= 45:
            findings.append({"severity":"medium","type":"Unusually long DNS label",
                "detail":f"Long DNS label observed: {item['query'][:100]}",
                "evidence":"A label is at least 45 characters; this alone does not prove tunneling."})

    # Repeated evenly-spaced DNS requests can be a beaconing clue (not a verdict).
    by_name = defaultdict(list)
    for item in dns_queries:
        by_name[item["query"]].append(item["time"])
    for name, times in by_name.items():
        if len(times) >= 8:
            gaps = [b-a for a,b in zip(sorted(times), sorted(times)[1:])]
            if gaps and mean(gaps) > 0 and pstdev(gaps) / mean(gaps) < 0.15:
                findings.append({"severity":"medium","type":"Periodic DNS activity",
                    "detail":f"{len(times)} queries for {name[:100]} have a regular interval.",
                    "evidence":"Coefficient of variation of query intervals below 0.15; investigate as possible beaconing."})

    duration = max(timestamps)-min(timestamps) if len(timestamps)>1 else 0
    flow_rows = []
    for (src,dst,sport,dport,proto), v in flows.items():
        flow_rows.append({"source":src,"destination":dst,"source_port":sport,
                          "destination_port":dport,"protocol":proto,**v})
    flow_rows.sort(key=lambda x:x["bytes"], reverse=True)
    findings.sort(key=lambda x: {"high":0,"medium":1,"low":2}.get(x["severity"],3))
    return {
        "summary":{"packets":len(packets),"ip_packets":sum(protocols.values()),
                   "total_bytes":total_bytes,"duration_seconds":round(duration,2),
                   "unique_flows":len(flows),"protocols":dict(protocols)},
        "flows":flow_rows[:5000],
        "top_talkers":[{"host":k,"bytes":v} for k,v in talkers.most_common(15)],
        "top_ports":[{"port":k,"packets":v} for k,v in ports.most_common(20)],
        "dns_queries":dns_queries[:1000],
        "http_hosts":[{"host":k,"requests":v} for k,v in http_hosts.most_common(20)],
        "findings":findings[:100]
    }
