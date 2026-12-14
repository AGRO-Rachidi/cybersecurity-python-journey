"""
packet_sniffer.py — Capture et analyse de paquets réseau sur localhost

Capture des paquets sur l'interface loopback (lo) et affiche un résumé
de chaque paquet : source, destination, protocole, taille.

Usage:
    python3 packet_sniffer.py
    python3 packet_sniffer.py --count 20
    python3 packet_sniffer.py --iface lo --count 10

AVERTISSEMENT LÉGAL:
    Capturer uniquement le trafic de votre propre machine (localhost).
    Capturer le trafic d'autrui est illégal dans la plupart des juridictions.

Pré-requis:
    pip install scapy
    Droits root (sudo) pour capturer sur la plupart des interfaces
"""

import sys
import argparse
from collections import Counter
from scapy.all import sniff, IP, TCP, UDP


# Compteurs globaux
packet_count = 0
protocols = Counter()
src_ips = Counter()
dst_ips = Counter()


def analyze_packet(packet):
    """
    Analyse un paquet capturé et affiche un résumé.
    Appelée par sniff() pour chaque paquet.
    """
    global packet_count
    packet_count += 1

    # Résumé court (fourni par Scapy)
    summary = packet.summary()

    # Taille du paquet
    size = len(packet)

    # Détection du protocole
    proto_name = "OTHER"
    if packet.haslayer(TCP):
        proto_name = "TCP"
        protocols["TCP"] += 1
    elif packet.haslayer(UDP):
        proto_name = "UDP"
        protocols["UDP"] += 1

    # Détection IP (source / destination)
    if packet.haslayer(IP):
        src = packet[IP].src
        dst = packet[IP].dst
        src_ips[src] += 1
        dst_ips[dst] += 1

        # Ports TCP si présents
        ports = ""
        if packet.haslayer(TCP):
            ports = f" :{packet[TCP].sport} → :{packet[TCP].dport}"
        elif packet.haslayer(UDP):
            ports = f" :{packet[UDP].sport} → :{packet[UDP].dport}"

        print(f"[{packet_count:04d}] {proto_name:<5} {size:>5}B  {src}{ports} → {dst}")
    else:
        print(f"[{packet_count:04d}] {proto_name:<5} {size:>5}B  {summary}")


def display_summary():
    """
    Affiche un résumé global après la capture.
    """
    print(f"\n=== Summary ===")
    print(f"Total packets captured: {packet_count}")

    print(f"\n=== Protocol Distribution ===")
    for proto, count in protocols.most_common():
        print(f"{proto:<10} {count}")

    print(f"\n=== Top Source IPs ===")
    for ip, count in src_ips.most_common(5):
        print(f"{ip:<20} {count}")

    print(f"\n=== Top Destination IPs ===")
    for ip, count in dst_ips.most_common(5):
        print(f"{ip:<20} {count}")


def main():
    # 1. Arguments
    parser = argparse.ArgumentParser(description="Capture et analyse de paquets réseau")
    parser.add_argument("--iface", default="lo", help="Interface réseau (défaut: lo)")
    parser.add_argument("--count", type=int, default=10, help="Nombre de paquets à capturer (défaut: 10)")
    args = parser.parse_args()

    print(f"=== Packet Sniffer ===")
    print(f"Interface: {args.iface}")
    print(f"Packets to capture: {args.count}")
    print(f"\n⚠️  Capture uniquement votre propre trafic.")
    print(f"Appuyez sur Ctrl+C pour arrêter.\n")

    # 2. Capture
    try:
        sniff(iface=args.iface, count=args.count, prn=analyze_packet)
    except PermissionError:
        print("Error: permission denied. Try: sudo python3 packet_sniffer.py")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n\nCapture interrupted by user.")

    # 3. Résumé
    display_summary()


if __name__ == "__main__":
    main()
    