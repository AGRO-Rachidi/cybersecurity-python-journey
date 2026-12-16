"""
smb_scanner.py — Scanner SMB avancé

Détecte et analyse les services SMB sur un serveur :
  - Informations serveur (OS, hostname, version SMB)
  - Liste des partages (accessibles ou non)
  - Détection de vulnérabilités (SMBv1, null session, invité)
  - Test d'accès aux partages (lecture)
  - Export JSON / CSV

Usage:
    python3 smb_scanner.py <host>
    python3 smb_scanner.py <host> --user admin --password secret
    python3 smb_scanner.py <host> --user admin --password secret --domain CORP
    python3 smb_scanner.py <host> --output report.json

AVERTISSEMENT LÉGAL:
    Scanner un serveur SMB qui n'est pas le vôtre sans autorisation
    explicite est illégal. Utilisez uniquement sur des machines que
    vous possédez ou pour lesquelles vous avez une autorisation écrite.

Pré-requis:
    pip install impacket
"""

import sys
import argparse
import json
import csv
from datetime import datetime
from impacket.smbconnection import SMBConnection, SessionError


# ============================================================
# CONNEXION SMB
# ============================================================

def connect_smb(host, user=None, password=None, domain=None, timeout=10):
    """
    Se connecte à un serveur SMB.
    
    Args:
        host: adresse IP ou hostname
        user: nom d'utilisateur (optionnel, None pour null session)
        password: mot de passe (optionnel)
        domain: domaine (optionnel)
        timeout: timeout en secondes
    
    Returns:
        SMBConnection ou None si échec
    """
    try:
        conn = SMBConnection(host, host, timeout=timeout)
        
        if user and password:
            conn.login(user, password, domain or "")
        else:
            # Null session (anonyme)
            conn.login("", "")
        
        return conn
    
    except SessionError as e:
        print(f"Error: SMB session error: {e}")
        return None
    except Exception as e:
        print(f"Error: {e}")
        return None


# ============================================================
# INFORMATIONS SERVEUR
# ============================================================

def get_server_info(conn):
    """
    Extrait les informations du serveur SMB.
    """
    info = {}
    
    try:
        info["os"] = conn.getServerOS()
    except Exception:
        info["os"] = "unknown"
    
    try:
        info["hostname"] = conn.getServerName()
    except Exception:
        info["hostname"] = "unknown"
    
    try:
        info["dialect"] = conn.getDialect()
    except Exception:
        info["dialect"] = "unknown"
    
    try:
        info["is_guest"] = conn.isGuestSession()
    except Exception:
        info["is_guest"] = False
    
    return info


# ============================================================
# LISTE DES PARTAGES
# ============================================================

def list_shares(conn):
    """
    Liste les partages SMB et teste leur accessibilité.
    """
    shares = []
    
    try:
        share_list = conn.listShares()
        
        for share in share_list:
            share_name = share["shi1_netname"][:-1]   # enlève le \x00 final
            share_type = share["shi1_type"]
            share_comment = share["shi1_remark"][:-1] if share["shi1_remark"] else ""
            
            # Type de partage
            type_map = {
                0: "disk",
                1: "printer",
                2: "device",
                3: "IPC",
            }
            share_type_name = type_map.get(share_type & 0xFFFF, "unknown")
            
            # Tester l'accès (essayer de lister le contenu)
            accessible = False
            try:
                conn.listPath(share_name, "*")
                accessible = True
            except Exception:
                accessible = False
            
            shares.append({
                "name": share_name,
                "type": share_type_name,
                "comment": share_comment,
                "accessible": accessible,
            })
    
    except Exception as e:
        print(f"Error listing shares: {e}")
    
    return shares


# ============================================================
# DÉTECTION DE VULNÉRABILITÉS
# ============================================================

def detect_vulnerabilities(conn, server_info):
    """
    Détecte les vulnérabilités SMB connues.
    """
    vulns = []
    
    # 1. SMBv1 (obsolète, vulnérable à EternalBlue, WannaCry)
    dialect = server_info.get("dialect", "")
    if "NT LM 0.12" in dialect or dialect == "NT LM 0.12":
        vulns.append({
            "name": "SMBv1",
            "severity": "HIGH",
            "description": "SMBv1 is obsolete and vulnerable to EternalBlue (MS17-010), WannaCry, etc.",
        })
    
    # 2. Null session (accès anonyme)
    try:
        if conn.isGuestSession():
            vulns.append({
                "name": "Null session / Guest access",
                "severity": "MEDIUM",
                "description": "The server allows anonymous/guest access to SMB.",
            })
    except Exception:
        pass
    
    # 3. Partages accessibles sans authentification
    # (vérifié dans list_shares)
    
    return vulns


# ============================================================
# AFFICHAGE
# ============================================================

def display_server_info(info):
    """Affiche les informations du serveur."""
    print(f"\n=== Server Info ===")
    print(f"  OS:       {info.get('os', 'unknown')}")
    print(f"  Hostname: {info.get('hostname', 'unknown')}")
    print(f"  Dialect:  {info.get('dialect', 'unknown')}")
    print(f"  Guest:    {info.get('is_guest', False)}")


def display_shares(shares):
    """Affiche les partages."""
    print(f"\n=== Shares ({len(shares)}) ===")
    if not shares:
        print("  (no shares found)")
        return
    
    for share in shares:
        status = "accessible" if share["accessible"] else "denied"
        print(f"  {share['name']:<20} ({share['type']:<8}) - {status}")
        if share["comment"]:
            print(f"    Comment: {share['comment']}")


def display_vulnerabilities(vulns):
    """Affiche les vulnérabilités."""
    print(f"\n=== Vulnerabilities ({len(vulns)}) ===")
    if not vulns:
        print("  (none detected)")
        return
    
    for vuln in vulns:
        print(f"  ⚠️  [{vuln['severity']}] {vuln['name']}")
        print(f"     {vuln['description']}")


# ============================================================
# EXPORT
# ============================================================

def build_report(host, server_info, shares, vulns):
    """Construit le rapport complet."""
    return {
        "generated_at": datetime.now().isoformat(),
        "target": host,
        "server_info": server_info,
        "shares": shares,
        "vulnerabilities": vulns,
    }


def export_json(filename, report):
    """Exporte en JSON."""
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\nReport exported to {filename} (JSON)")


def export_csv(filename, report):
    """Exporte en CSV."""
    with open(filename, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        
        writer.writerow(["=== Server Info ==="])
        writer.writerow(["Key", "Value"])
        for key, value in report["server_info"].items():
            writer.writerow([key, value])
        writer.writerow([])
        
        writer.writerow(["=== Shares ==="])
        writer.writerow(["Name", "Type", "Accessible", "Comment"])
        for share in report["shares"]:
            writer.writerow([share["name"], share["type"], share["accessible"], share["comment"]])
        writer.writerow([])
        
        writer.writerow(["=== Vulnerabilities ==="])
        writer.writerow(["Name", "Severity", "Description"])
        for vuln in report["vulnerabilities"]:
            writer.writerow([vuln["name"], vuln["severity"], vuln["description"]])
    
    print(f"\nReport exported to {filename} (CSV)")


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Scanner SMB avancé",
        epilog="AVERTISSEMENT: n'utilisez que sur des machines autorisées."
    )
    
    parser.add_argument("host", help="Adresse IP ou hostname du serveur")
    parser.add_argument("--user", help="Nom d'utilisateur (optionnel)")
    parser.add_argument("--password", help="Mot de passe (optionnel)")
    parser.add_argument("--domain", help="Domaine (optionnel)")
    parser.add_argument("--output", help="Export du rapport (.json ou .csv)")
    parser.add_argument("--timeout", type=int, default=10, help="Timeout en secondes")
    
    args = parser.parse_args()
    
    print(f"=== SMB Scanner ===")
    print(f"Target: {args.host}")
    print(f"\n⚠️  N'utilisez que sur des machines autorisées.")
    
    # Connexion
    conn = connect_smb(
        host=args.host,
        user=args.user,
        password=args.password,
        domain=args.domain,
        timeout=args.timeout
    )
    
    if not conn:
        print("Error: could not connect to SMB server.")
        sys.exit(1)
    
    print(f"✅ Connected to {args.host}")
    
    # Informations serveur
    server_info = get_server_info(conn)
    display_server_info(server_info)
    
    # Partages
    shares = list_shares(conn)
    display_shares(shares)
    
    # Vulnérabilités
    vulns = detect_vulnerabilities(conn, server_info)
    display_vulnerabilities(vulns)
    
    # Export
    if args.output:
        report = build_report(args.host, server_info, shares, vulns)
        ext = args.output.lower().split(".")[-1]
        if ext == "json":
            export_json(args.output, report)
        elif ext == "csv":
            export_csv(args.output, report)
        else:
            print(f"\nWarning: unknown format '.{ext}' (use .json or .csv)")
    
    # Fermer
    conn.close()
    print(f"\n🔌 Connection closed.")


if __name__ == "__main__":
    main()
