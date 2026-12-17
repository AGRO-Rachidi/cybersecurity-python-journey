# Capture et analyse de paquets réseau

Cet outil capture des paquets réseau sur une interface (localhost par défaut) et les analyse : protocoles, flags TCP, TTL, requêtes DNS, requêtes HTTP, et détection d'anomalies (scans, brute-force, DNS suspect).

C'est utile en cybersécurité pour comprendre le trafic réseau, détecter des scans de ports, et repérer des activités suspectes.

## Pré-requis

- `pip install scapy` (ou `sudo apt install python3-scapy`)
- Droits root (`sudo`) pour capturer

## Usage

```bash
sudo python3 packet_sniffer.py
sudo python3 packet_sniffer.py --count 100
sudo python3 packet_sniffer.py --iface lo --count 50
sudo python3 packet_sniffer.py --output report.json
sudo python3 packet_sniffer.py --output report.csv
sudo python3 packet_sniffer.py --output report.html
sudo python3 packet_sniffer.py --threshold 20 --window 30
```

## Ce que l'outil fait

1. Capture les paquets sur l'interface spécifiée (`lo` par défaut)
2. Affiche chaque paquet en temps réel : protocole, TTL, flags TCP, IP:port source → destination
3. Analyse les flags TCP (SYN, ACK, FIN, RST, PSH, URG)
4. Détecte 7 types de scans : SYN, FIN, XMAS, NULL, ACK, UDP, brute-force
5. Fait de l'OS fingerprinting par TTL (Linux=64, Windows=128, Cisco=255)
6. Extrait les requêtes DNS (domaines)
7. Extrait les requêtes HTTP (méthodes, URLs, User-Agents)
8. Détecte les anomalies (SYN scan, DNS suspect avec TLD malveillants)
9. Exporte le rapport en JSON, CSV ou HTML

## Exemple de sortie

```
[0001] TCP   TTL=64  SYN          127.0.0.1 :54321 → :8080 → 127.0.0.1
[0002] TCP   TTL=64  SYN-ACK      127.0.0.1 :8080 → :54321 → 127.0.0.1
[0003] TCP   TTL=64  ACK          127.0.0.1 :54321 → :8080 → 127.0.0.1
[0004] TCP   TTL=64  PSH-ACK      127.0.0.1 :54321 → :8080 → 127.0.0.1

=== Summary ===
Total packets captured: 50

=== Protocol Distribution ===
  TCP        45
  UDP        5

=== TCP Flags ===
  ACK        20
  SYN        15
  PSH-ACK    10

=== TTL Distribution (OS Fingerprinting) ===
  TTL=64     50    (Linux/macOS)

=== Top DNS Queries ===
  google.com                          3
  github.com                          2

=== HTTP Methods ===
  GET                                 5
  POST                                2

=== Anomalies ===
  ⚠️ Possible SYN scan: 127.0.0.1 → 127.0.0.1 (15 ports in 10s)
```

## Ce que j'ai appris en le construisant

- `scapy` — capture de paquets avec `sniff()`
- `packet.haslayer()` — accès aux couches (IP, TCP, UDP, DNS, Raw)
- Bitwise AND (`&`) — extraction des flags TCP (6 bits)
- OS fingerprinting par TTL
- Extraction DNS (`qd.qname`) et HTTP (payload Raw)
- Détection de scans par trackers temporels
- Export multi-format (JSON, CSV, HTML)
- `argparse` avec seuils configurables

## Limites

- HTTPS/SSH chiffrés → pas de contenu visible
- DNS en clair seulement (UDP 53)
- HTTP en clair seulement
- Détection de scans basée sur des seuils (configurable via `--threshold` et `--window`)
- Dépend de `sudo` pour la capture
