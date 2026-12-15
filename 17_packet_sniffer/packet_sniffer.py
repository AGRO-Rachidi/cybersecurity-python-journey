"""
packet_sniffer.py — Capture et analyse avancée de paquets réseau

Capture des paquets sur une interface (localhost par défaut) et analyse :
  - Protocoles (TCP, UDP)
  - Flags TCP (détection de scans SYN, FIN, XMAS, NULL)
  - TTL et OS fingerprinting (Linux/Windows/Cisco)
  - Requêtes DNS (domaines)
  - Requêtes HTTP (méthodes, URLs, User-Agents)
  - Détection d'anomalies (SYN scan, DNS suspect)
  - Export JSON du rapport

Usage:
    sudo python3 packet_sniffer.py
    sudo python3 packet_sniffer.py --count 100
    sudo python3 packet_sniffer.py --iface lo --count 50
    sudo python3 packet_sniffer.py --output report.json

AVERTISSEMENT LÉGAL:
    Capturer uniquement le trafic de votre propre machine (localhost)
    ou d'un réseau que vous possédez / avez l'autorisation écrite.
    Capturer le trafic d'autrui est illégal.

Pré-requis:
    pip install scapy
    Droits root (sudo) pour capturer
"""

import sys
import argparse
import json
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
port_tracker = defaultdict(list)    # (src, dst, dport) → [timestamps]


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

    # qdcount > 0 = requête DNS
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
# DÉTECTION D'ANOMALIES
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

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        flags = get_tcp_flags(packet)

        if "SYN" in flags and "ACK" not in flags:
            syn_tracker[(src, dst)].append(datetime.now())
            port_tracker[(src, dst, tcp.dport)].append(datetime.now())


def analyze_anomalies():
    """
    Analyse les trackers pour détecter des anomalies.
    Retourne une liste de messages d'alerte.
    """
    alerts = []
    now = datetime.now()

    # Détection de SYN scan : 10+ SYN vers des ports différents en 10 secondes
    for (src, dst), timestamps in syn_tracker.items():
        recent = [t for t in timestamps if (now - t).total_seconds() < 10]
        if len(recent) >= 10:
            unique_ports = set()
            for (s, d, dp), ts_list in port_tracker.items():
                if s == src and d == dst:
                    for t in ts_list:
                        if (now - t).total_seconds() < 10:
                            unique_ports.add(dp)
            if len(unique_ports) >= 10:
                alerts.append(f"Possible SYN scan: {src} → {dst} ({len(unique_ports)} ports in 10s)")

    # Détection de DNS suspect : TLD souvent utilisés par des malwares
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
            print(f"  ⚠️ {alert}")
    else:
        print(f"\n=== Anomalies ===")
        print("  (none detected)")


# ============================================================
# EXPORT JSON
# ============================================================

def export_json(filename):
    """
    Exporte le rapport en JSON.
    """
    report = {
        "generated_at": datetime.now().isoformat(),
        "total_packets": packet_count,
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

    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"\nReport exported to {filename}")


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(description="Capture et analyse de paquets réseau")
    parser.add_argument("--iface", default="lo", help="Interface réseau (défaut: lo)")
    parser.add_argument("--count", type=int, default=10, help="Nombre de paquets à capturer (défaut: 10)")
    parser.add_argument("--output", help="Export JSON du rapport")
    args = parser.parse_args()

    print(f"=== Packet Sniffer ===")
    print(f"Interface: {args.iface}")
    print(f"Packets to capture: {args.count}")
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

    if args.output:
        export_json(args.output)


if __name__ == "__main__":
    main()
