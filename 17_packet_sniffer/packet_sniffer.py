"""
packet_sniffer.py — Capture et analyse avancée de paquets réseau (v3 - finale)

Capture des paquets sur une interface (localhost par défaut) et analyse :
  - Protocoles (TCP, UDP)
  - Flags TCP (détection de scans SYN, FIN, XMAS, NULL, ACK)
  - Détection de scans UDP
  - Détection de brute-force (même port, beaucoup de connexions)
  - Détection de scans lents (seuil configurable)
  - TTL et OS fingerprinting (Linux/Windows/Cisco)
  - Requêtes DNS (domaines)
  - Requêtes HTTP (méthodes, URLs, User-Agents)
  - Détection d'anomalies (SYN scan, DNS suspect)
  - Export JSON, CSV, HTML

Usage:
    sudo python3 packet_sniffer.py
    sudo python3 packet_sniffer.py --count 100
    sudo python3 packet_sniffer.py --iface lo --count 50
    sudo python3 packet_sniffer.py --output report.json
    sudo python3 packet_sniffer.py --output report.csv
    sudo python3 packet_sniffer.py --output report.html
    sudo python3 packet_sniffer.py --threshold 20 --window 30

AVERTISSEMENT LÉGAL:
    Capturer uniquement le trafic de votre propre machine (localhost)
    ou d'un réseau que vous possédez / avez l'autorisation écrite.
    Capturer le trafic d'autrui est illégal.

Pré-requis:
    pip install scapy  (ou sudo apt install python3-scapy)
    Droits root (sudo) pour capturer
"""

import sys
import argparse
import json
import csv
from collections import Counter, defaultdict
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP, DNS, Raw


# ============================================================
# COMPTEURS GLOBAUX
# ============================================================

packet_count = 0
protocols = Counter()
src_ips = Counter()
dst_ips = Counter()
tcp_flags = Counter()
ttl_values = Counter()
dns_queries = Counter()
http_methods = Counter()
http_urls = Counter()
http_user_agents = Counter()

# Trackers pour la détection d'anomalies
syn_tracker = defaultdict(list)     # (src, dst) → [timestamps]
fin_tracker = defaultdict(list)     # (src, dst) → [timestamps]
xmas_tracker = defaultdict(list)    # (src, dst) → [timestamps]
null_tracker = defaultdict(list)    # (src, dst) → [timestamps]
ack_tracker = defaultdict(list)     # (src, dst) → [timestamps]
udp_tracker = defaultdict(list)     # (src, dst) → [timestamps]
port_tracker = defaultdict(list)    # (src, dst, dport) → [timestamps]
bruteforce_tracker = defaultdict(list)  # (src, dst, dport) → [timestamps]

# Configuration (modifiable via argparse)
THRESHOLD = 10      # nombre de paquets pour déclencher une alerte
WINDOW = 10         # fenêtre temporelle en secondes


# ============================================================
# EXTRACTION DES FLAGS TCP
# ============================================================

def get_tcp_flags(packet):
    """
    Retourne la liste des flags TCP actifs.
    Ex: ["SYN"], ["SYN", "ACK"], ["FIN", "PSH", "URG"]
    """
    if not packet.haslayer(TCP):
        return []

    flags = packet[TCP].flags
    result = []

    # Les flags TCP sont des bits dans le champ flags
    if flags & 0x01:
        result.append("FIN")
    if flags & 0x02:
        result.append("SYN")
    if flags & 0x04:
        result.append("RST")
    if flags & 0x08:
        result.append("PSH")
    if flags & 0x10:
        result.append("ACK")
    if flags & 0x20:
        result.append("URG")

    return result


# ============================================================
# OS FINGERPRINTING PAR TTL
# ============================================================

def guess_os_from_ttl(ttl):
    """
    Devine l'OS source à partir du TTL.
    TTL initiaux typiques :
      - Linux/macOS : 64
      - Windows : 128
      - Cisco/routeurs : 255
    """
    if ttl <= 64:
        return "Linux/macOS"
    elif ttl <= 128:
        return "Windows"
    else:
        return "Cisco/network"


# ============================================================
# ANALYSE DNS
# ============================================================

def analyze_dns(packet):
    """
    Extrait les requêtes DNS (domaines) d'un paquet.
    """
    if not packet.haslayer(DNS):
        return

    dns = packet[DNS]

    if dns.qdcount > 0 and dns.qd is not None:
        try:
            qname = dns.qd.qname.decode("utf-8", errors="ignore").rstrip(".")
            if qname:
                dns_queries[qname] += 1
        except (AttributeError, UnicodeDecodeError):
            pass


# ============================================================
# ANALYSE HTTP
# ============================================================

def analyze_http(packet):
    """
    Extrait les informations HTTP d'un paquet (si le payload en contient).
    """
    if not packet.haslayer(Raw):
        return

    try:
        payload = packet[Raw].load.decode("utf-8", errors="ignore")
    except (AttributeError, UnicodeDecodeError):
        return

    lines = payload.split("\r\n")
    if not lines:
        return

    first_line = lines[0]
    parts = first_line.split(" ")

    if len(parts) >= 3 and parts[2].startswith("HTTP/"):
        method = parts[0]
        url = parts[1]

        if method in ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"):
            http_methods[method] += 1
            http_urls[url] += 1

    # Détection du User-Agent
    for line in lines:
        if line.lower().startswith("user-agent:"):
            ua = line.split(":", 1)[1].strip()
            if ua:
                http_user_agents[ua] += 1
            break


# ============================================================
# DÉTECTION D'ANOMALIES — COLLECTE
# ============================================================

def detect_anomalies(packet):
    """
    Collecte les données pour la détection d'anomalies.
    L'analyse se fait après la capture (analyze_anomalies).
    """
    if not packet.haslayer(IP):
        return

    src = packet[IP].src
    dst = packet[IP].dst
    now = datetime.now()

    # TCP : flags + ports
    if packet.haslayer(TCP):
        tcp = packet[TCP]
        flags = get_tcp_flags(packet)
        dport = tcp.dport

        # SYN sans ACK = tentative de connexion
        if "SYN" in flags and "ACK" not in flags:
            syn_tracker[(src, dst)].append(now)
            port_tracker[(src, dst, dport)].append(now)
            bruteforce_tracker[(src, dst, dport)].append(now)

        # FIN sans ACK = FIN scan
        elif "FIN" in flags and "ACK" not in flags:
            fin_tracker[(src, dst)].append(now)

        # XMAS = FIN + PSH + URG
        elif "FIN" in flags and "PSH" in flags and "URG" in flags:
            xmas_tracker[(src, dst)].append(now)

        # NULL = aucun flag
        elif len(flags) == 0:
            null_tracker[(src, dst)].append(now)

        # ACK scan = ACK vers des ports différents (sans SYN)
        elif "ACK" in flags and "SYN" not in flags:
            ack_tracker[(src, dst)].append(now)

    # UDP : ports
    elif packet.haslayer(UDP):
        udp = packet[UDP]
        udp_tracker[(src, dst)].append(now)


# ============================================================
# DÉTECTION D'ANOMALIES — ANALYSE
# ============================================================

def analyze_anomalies():
    """
    Analyse les trackers pour détecter des anomalies.
    Retourne une liste de messages d'alerte.
    """
    alerts = []
    now = datetime.now()

    def recent(timestamps):
        """Retourne les timestamps dans la fenêtre temporelle."""
        return [t for t in timestamps if (now - t).total_seconds() < WINDOW]

    # 1. SYN scan : SYN vers des ports différents
    for (src, dst), timestamps in syn_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= THRESHOLD:
            unique_ports = set()
            for (s, d, dp), ts_list in port_tracker.items():
                if s == src and d == dst:
                    for t in ts_list:
                        if (now - t).total_seconds() < WINDOW:
                            unique_ports.add(dp)
            if len(unique_ports) >= THRESHOLD:
                alerts.append(f"Possible SYN scan: {src} → {dst} ({len(unique_ports)} ports in {WINDOW}s)")

    # 2. FIN scan : FIN sans ACK
    for (src, dst), timestamps in fin_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= THRESHOLD:
            alerts.append(f"Possible FIN scan: {src} → {dst} ({len(recent_ts)} FIN in {WINDOW}s)")

    # 3. XMAS scan : FIN + PSH + URG
    for (src, dst), timestamps in xmas_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= 5:
            alerts.append(f"Possible XMAS scan: {src} → {dst} ({len(recent_ts)} XMAS in {WINDOW}s)")

    # 4. NULL scan : aucun flag
    for (src, dst), timestamps in null_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= 5:
            alerts.append(f"Possible NULL scan: {src} → {dst} ({len(recent_ts)} NULL in {WINDOW}s)")

    # 5. ACK scan : ACK vers des ports différents
    for (src, dst), timestamps in ack_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= THRESHOLD:
            unique_ports = set()
            for (s, d, dp), ts_list in port_tracker.items():
                if s == src and d == dst:
                    for t in ts_list:
                        if (now - t).total_seconds() < WINDOW:
                            unique_ports.add(dp)
            if len(unique_ports) >= THRESHOLD:
                alerts.append(f"Possible ACK scan: {src} → {dst} ({len(unique_ports)} ports in {WINDOW}s)")

    # 6. UDP scan : UDP vers des ports différents
    for (src, dst), timestamps in udp_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= THRESHOLD:
            alerts.append(f"Possible UDP scan: {src} → {dst} ({len(recent_ts)} UDP in {WINDOW}s)")

    # 7. Brute-force : beaucoup de SYN vers le MÊME port
    for (src, dst, dport), timestamps in bruteforce_tracker.items():
        recent_ts = recent(timestamps)
        if len(recent_ts) >= THRESHOLD:
            alerts.append(f"Possible brute-force: {src} → {dst}:{dport} ({len(recent_ts)} SYN in {WINDOW}s)")

    # 8. DNS suspect : TLD souvent utilisés par des malwares
    suspicious_tlds = (".xyz", ".top", ".club", ".tk", ".ml", ".ga", ".cf")
    for domain, count in dns_queries.items():
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            alerts.append(f"Suspicious DNS query: {domain} ({count} times)")

    return alerts


# ============================================================
# ANALYSE PRINCIPALE (appelée par sniff)
# ============================================================

def analyze_packet(packet):
    """
    Analyse un paquet capturé. Appelée par sniff() pour chaque paquet.
    """
    global packet_count
    packet_count += 1

    # Protocole
    proto_name = "OTHER"
    if packet.haslayer(TCP):
        proto_name = "TCP"
        protocols["TCP"] += 1
    elif packet.haslayer(UDP):
        proto_name = "UDP"
        protocols["UDP"] += 1

    # IP
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        ttl = packet[IP].ttl
        src_ips[src] += 1
        dst_ips[dst] += 1
        ttl_values[ttl] += 1

        flags_str = ""
        ports_str = ""
        if packet.haslayer(TCP):
            flags = get_tcp_flags(packet)
            for flag in flags:
                tcp_flags[flag] += 1
            flags_str = "-".join(flags)
            ports_str = f" :{packet[TCP].sport} → :{packet[TCP].dport}"
        elif packet.haslayer(UDP):
            ports_str = f" :{packet[UDP].sport} → :{packet[UDP].dport}"

        print(f"[{packet_count:04d}] {proto_name:<5} TTL={ttl:<3} {flags_str:<12} {src}{ports_str} → {dst}")

    # Analyse DNS
    analyze_dns(packet)

    # Analyse HTTP
    analyze_http(packet)

    # Détection d'anomalies (collecte)
    detect_anomalies(packet)


# ============================================================
# RÉSUMÉ
# ============================================================

def display_summary():
    """
    Affiche un résumé global de la capture.
    """
    print(f"\n{'=' * 60}")
    print(f"=== Summary ===")
    print(f"Total packets captured: {packet_count}")

    print(f"\n=== Protocol Distribution ===")
    for proto, count in protocols.most_common():
        print(f"  {proto:<10} {count}")

    print(f"\n=== Top Source IPs ===")
    for ip, count in src_ips.most_common(5):
        print(f"  {ip:<20} {count}")

    print(f"\n=== Top Destination IPs ===")
    for ip, count in dst_ips.most_common(5):
        print(f"  {ip:<20} {count}")

    print(f"\n=== TCP Flags ===")
    for flag, count in tcp_flags.most_common():
        print(f"  {flag:<10} {count}")

    print(f"\n=== TTL Distribution (OS Fingerprinting) ===")
    for ttl, count in ttl_values.most_common(5):
        os_guess = guess_os_from_ttl(ttl)
        print(f"  TTL={ttl:<5} {count:<5} ({os_guess})")

    if dns_queries:
        print(f"\n=== Top DNS Queries ===")
        for domain, count in dns_queries.most_common(10):
            print(f"  {domain:<40} {count}")

    if http_methods:
        print(f"\n=== HTTP Methods ===")
        for method, count in http_methods.most_common():
            print(f"  {method:<10} {count}")

    if http_urls:
        print(f"\n=== Top HTTP URLs ===")
        for url, count in http_urls.most_common(10):
            print(f"  {url:<50} {count}")

    if http_user_agents:
        print(f"\n=== HTTP User-Agents ===")
        for ua, count in http_user_agents.most_common(5):
            print(f"  {ua[:60]:<60} {count}")

    alerts = analyze_anomalies()
    if alerts:
        print(f"\n=== Anomalies ===")
        for alert in alerts:
            print(f"  ⚠️  {alert}")
    else:
        print(f"\n=== Anomalies ===")
        print("  (none detected)")


# ============================================================
# EXPORT — JSON, CSV, HTML
# ============================================================

def build_report():
    """
    Construit le rapport complet (dict) pour l'export.
    """
    return {
        "generated_at": datetime.now().isoformat(),
        "total_packets": packet_count,
        "threshold": THRESHOLD,
        "window": WINDOW,
        "protocols": dict(protocols),
        "src_ips": dict(src_ips.most_common(20)),
        "dst_ips": dict(dst_ips.most_common(20)),
        "tcp_flags": dict(tcp_flags),
        "ttl_distribution": dict(ttl_values),
        "dns_queries": dict(dns_queries.most_common(50)),
        "http_methods": dict(http_methods),
        "http_urls": dict(http_urls.most_common(50)),
        "http_user_agents": dict(http_user_agents.most_common(20)),
        "anomalies": analyze_anomalies(),
    }


def export_json(filename):
    """
    Exporte le rapport en JSON.
    """
    report = build_report()
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nReport exported to {filename} (JSON)")


def export_csv(filename):
    """
    Exporte le rapport en CSV.
    Un fichier CSV avec plusieurs sections : protocoles, IPs, flags, etc.
    """
    report = build_report()

    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)

        # Section : résumé
        writer.writerow(["=== Summary ==="])
        writer.writerow(["Key", "Value"])
        writer.writerow(["generated_at", report["generated_at"]])
        writer.writerow(["total_packets", report["total_packets"]])
        writer.writerow([])

        # Section : protocoles
        writer.writerow(["=== Protocols ==="])
        writer.writerow(["Protocol", "Count"])
        for proto, count in report["protocols"].items():
            writer.writerow([proto, count])
        writer.writerow([])

        # Section : top source IPs
        writer.writerow(["=== Top Source IPs ==="])
        writer.writerow(["IP", "Count"])
        for ip, count in report["src_ips"].items():
            writer.writerow([ip, count])
        writer.writerow([])

        # Section : top destination IPs
        writer.writerow(["=== Top Destination IPs ==="])
        writer.writerow(["IP", "Count"])
        for ip, count in report["dst_ips"].items():
            writer.writerow([ip, count])
        writer.writerow([])

        # Section : TCP flags
        writer.writerow(["=== TCP Flags ==="])
        writer.writerow(["Flag", "Count"])
        for flag, count in report["tcp_flags"].items():
            writer.writerow([flag, count])
        writer.writerow([])

        # Section : DNS
        if report["dns_queries"]:
            writer.writerow(["=== DNS Queries ==="])
            writer.writerow(["Domain", "Count"])
            for domain, count in report["dns_queries"].items():
                writer.writerow([domain, count])
            writer.writerow([])

        # Section : anomalies
        writer.writerow(["=== Anomalies ==="])
        writer.writerow(["Alert"])
        for alert in report["anomalies"]:
            writer.writerow([alert])

    print(f"\nReport exported to {filename} (CSV)")


def export_html(filename):
    """
    Exporte le rapport en HTML (page lisible dans un navigateur).
    """
    report = build_report()

    # Construction des sections HTML
    html_parts = []
    html_parts.append("<html><head><meta charset='utf-8'>")
    html_parts.append("<title>Packet Sniffer Report</title>")
    html_parts.append("<style>")
    html_parts.append("body { font-family: monospace; margin: 20px; }")
    html_parts.append("h1 { color: #1F4E79; }")
    html_parts.append("h2 { color: #2E75B6; margin-top: 30px; }")
    html_parts.append("table { border-collapse: collapse; margin: 10px 0; }")
    html_parts.append("th, td { border: 1px solid #ccc; padding: 5px 10px; text-align: left; }")
    html_parts.append("th { background: #EAF1F8; }")
    html_parts.append(".alert { color: #C55A11; font-weight: bold; }")
    html_parts.append("</style></head><body>")

    html_parts.append(f"<h1>Packet Sniffer Report</h1>")
    html_parts.append(f"<p>Generated: {report['generated_at']}</p>")
    html_parts.append(f"<p>Total packets: {report['total_packets']}</p>")

    # Protocoles
    html_parts.append("<h2>Protocols</h2><table>")
    html_parts.append("<tr><th>Protocol</th><th>Count</th></tr>")
    for proto, count in report["protocols"].items():
        html_parts.append(f"<tr><td>{proto}</td><td>{count}</td></tr>")
    html_parts.append("</table>")

    # Top IPs
    html_parts.append("<h2>Top Source IPs</h2><table>")
    html_parts.append("<tr><th>IP</th><th>Count</th></tr>")
    for ip, count in report["src_ips"].items():
        html_parts.append(f"<tr><td>{ip}</td><td>{count}</td></tr>")
    html_parts.append("</table>")

    # TCP Flags
    html_parts.append("<h2>TCP Flags</h2><table>")
    html_parts.append("<tr><th>Flag</th><th>Count</th></tr>")
    for flag, count in report["tcp_flags"].items():
        html_parts.append(f"<tr><td>{flag}</td><td>{count}</td></tr>")
    html_parts.append("</table>")

    # DNS
    if report["dns_queries"]:
        html_parts.append("<h2>DNS Queries</h2><table>")
        html_parts.append("<tr><th>Domain</th><th>Count</th></tr>")
        for domain, count in report["dns_queries"].items():
            html_parts.append(f"<tr><td>{domain}</td><td>{count}</td></tr>")
        html_parts.append("</table>")

    # HTTP
    if report["http_methods"]:
        html_parts.append("<h2>HTTP Methods</h2><table>")
        html_parts.append("<tr><th>Method</th><th>Count</th></tr>")
        for method, count in report["http_methods"].items():
            html_parts.append(f"<tr><td>{method}</td><td>{count}</td></tr>")
        html_parts.append("</table>")

    # Anomalies
    html_parts.append("<h2>Anomalies</h2>")
    if report["anomalies"]:
        html_parts.append("<ul>")
        for alert in report["anomalies"]:
            html_parts.append(f"<li class='alert'>⚠️  {alert}</li>")
        html_parts.append("</ul>")
    else:
        html_parts.append("<p>(none detected)</p>")

    html_parts.append("</body></html>")

    with open(filename, "w", encoding="utf-8") as f:
        f.write("\n".join(html_parts))

    print(f"\nReport exported to {filename} (HTML)")


# ============================================================
# MAIN
# ============================================================

def main():
    global THRESHOLD, WINDOW

    parser = argparse.ArgumentParser(description="Capture et analyse de paquets réseau")
    parser.add_argument("--iface", default="lo", help="Interface réseau (défaut: lo)")
    parser.add_argument("--count", type=int, default=10, help="Nombre de paquets à capturer (défaut: 10)")
    parser.add_argument("--output", help="Export du rapport (extension: .json, .csv, .html)")
    parser.add_argument("--threshold", type=int, default=10, help="Seuil de détection (défaut: 10)")
    parser.add_argument("--window", type=int, default=10, help="Fenêtre temporelle en secondes (défaut: 10)")
    args = parser.parse_args()

    THRESHOLD = args.threshold
    WINDOW = args.window

    print(f"=== Packet Sniffer ===")
    print(f"Interface: {args.iface}")
    print(f"Packets to capture: {args.count}")
    print(f"Detection threshold: {THRESHOLD} packets in {WINDOW}s")
    print(f"\n⚠️  Capture uniquement votre propre trafic.")
    print(f"Appuyez sur Ctrl+C pour arrêter.\n")

    try:
        sniff(iface=args.iface, count=args.count, prn=analyze_packet)
    except PermissionError:
        print("Error: permission denied. Try: sudo python3 packet_sniffer.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\nCapture interrupted by user.")

    display_summary()

    # Export selon l'extension
    if args.output:
        ext = args.output.lower().split(".")[-1]
        if ext == "json":
            export_json(args.output)
        elif ext == "csv":
            export_csv(args.output)
        elif ext == "html":
            export_html(args.output)
        else:
            print(f"\nWarning: unknown output format '.{ext}' (use .json, .csv, or .html)")
            print(f"Falling back to JSON.")
            export_json(args.output + ".json")


if __name__ == "__main__":
    main()
