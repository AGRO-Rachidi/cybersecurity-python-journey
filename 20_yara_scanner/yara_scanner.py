"""
yara_scanner.py — Scanner de fichiers avec des règles YARA

Scanne des fichiers (ou des dossiers) avec des règles YARA pour détecter
des patterns de malware.

Usage:
    python3 yara_scanner.py <file>
    python3 yara_scanner.py <file> --rules rules.yar
    python3 yara_scanner.py <directory> --rules rules.yar
    python3 yara_scanner.py <file> --output report.json

AVERTISSEMENT LÉGAL:
    Scanner uniquement des fichiers que vous possédez ou pour lesquels
    vous avez une autorisation. Ne scannez pas les fichiers d'autrui.

Pré-requis:
    pip install yara-python
"""

import sys
import argparse
import json
from pathlib import Path
from datetime import datetime
import yara


# ============================================================
# RÈGLES YARA PAR DÉFAUT (si --rules n'est pas fourni)
# ============================================================

DEFAULT_RULES = r"""
rule EICAR_Test {
    meta:
        description = "EICAR antivirus test file"
        severity = "high"
        author = "standard test"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule PE_Executable {
    meta:
        description = "Windows PE executable (MZ header)"
        severity = "info"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule Suspicious_PowerShell {
    meta:
        description = "PowerShell encoded command"
        severity = "medium"
    strings:
        $ps1 = "powershell" nocase
        $enc = "-enc" nocase
        $enc2 = "-encodedcommand" nocase
    condition:
        $ps1 and ($enc or $enc2)
}

rule Suspicious_Base64 {
    meta:
        description = "Long base64-encoded string (potential payload)"
        severity = "low"
    strings:
        $b64 = /[A-Za-z0-9+\/]{100,}={0,2}/
    condition:
        $b64
}

rule Suspicious_URL {
    meta:
        description = "Suspicious URL pattern"
        severity = "low"
    strings:
        $url = /https?:..[^\s"']+/
    condition:
        $url
}
"""
# ============================================================
# COMPILATION DES RÈGLES
# ============================================================

def compile_rules(rules_file=None):
    """
    Compile les règles YARA.
    
    Args:
        rules_file: chemin vers un fichier .yar (ou None pour les règles par défaut)
    
    Returns:
        objet rules compilé
    """
    try:
        if rules_file:
            rules = yara.compile(filepath=rules_file)
            print(f"Loaded rules from: {rules_file}")
        else:
            rules = yara.compile(source=DEFAULT_RULES)
            print("Loaded default rules (5 rules)")
        return rules
    except yara.SyntaxError as e:
        print(f"Error: YARA syntax error: {e}")
        sys.exit(1)
    except FileNotFoundError:
        print(f"Error: rules file '{rules_file}' not found")
        sys.exit(1)
    except Exception as e:
        print(f"Error compiling rules: {e}")
        sys.exit(1)


# ============================================================
# SCAN D'UN FICHIER
# ============================================================

def scan_file(rules, filepath):
    """
    Scanne un fichier avec les règles YARA.
    
    Returns:
        liste de matches (ou liste vide)
    """
    try:
        matches = rules.match(str(filepath))
        return matches
    except Exception as e:
        print(f"Error scanning {filepath}: {e}")
        return []


def display_match(filepath, match):
    """
    Affiche un match YARA.
    """
    print(f"\n[MATCH] {filepath}")
    print(f"  Rule: {match.rule}")
    
    if match.tags:
        print(f"  Tags: {', '.join(match.tags)}")
    
    if match.meta:
        print(f"  Meta:")
        for key, value in match.meta.items():
            print(f"    {key}: {value}")


# ============================================================
# SCAN D'UN DOSSIER
# ============================================================

def scan_directory(rules, directory):
    """
    Scanne tous les fichiers d'un dossier (récursivement).
    
    Returns:
        dict {filepath: [matches]}
    """
    results = {}
    
    for filepath in Path(directory).rglob("*"):
        if filepath.is_file():
            matches = scan_file(rules, filepath)
            if matches:
                results[str(filepath)] = matches
    
    return results


# ============================================================
# EXPORT
# ============================================================

def export_json(filename, results, target):
    """
    Exporte les résultats en JSON.
    """
    report = {
        "generated_at": datetime.now().isoformat(),
        "target": target,
        "total_files_scanned": 0,
        "total_matches": 0,
        "files": [],
    }
    
    for filepath, matches in results.items():
        file_entry = {
            "file": filepath,
            "matches": [],
        }
        for match in matches:
            file_entry["matches"].append({
                "rule": match.rule,
                "tags": list(match.tags) if match.tags else [],
                "meta": dict(match.meta) if match.meta else {},
            })
        report["files"].append(file_entry)
        report["total_files_scanned"] += 1
        report["total_matches"] += len(matches)
    
    with open(filename, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    
    print(f"\nReport exported to {filename} (JSON)")


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Scanner de fichiers avec des règles YARA",
        epilog="AVERTISSEMENT: scannez uniquement vos propres fichiers."
    )
    
    parser.add_argument("target", help="Fichier ou dossier à scanner")
    parser.add_argument("--rules", help="Fichier de règles YARA (.yar)")
    parser.add_argument("--output", help="Export JSON du rapport")
    
    args = parser.parse_args()
    
    target = Path(args.target)
    
    if not target.exists():
        print(f"Error: '{target}' not found")
        sys.exit(1)
    
    print(f"=== YARA Scanner ===")
    print(f"Target: {target}")
    print(f"\n⚠️  Scannez uniquement vos propres fichiers.")
    
    # Compiler les règles
    rules = compile_rules(args.rules)
    
    # Scanner
    results = {}
    total_matches = 0
    
    if target.is_file():
        print(f"\nScanning file: {target}\n")
        matches = scan_file(rules, target)
        if matches:
            for match in matches:
                display_match(target, match)
                total_matches += 1
            results[str(target)] = matches
        else:
            print(f"[OK] {target} - no matches")
    
    elif target.is_dir():
        print(f"\nScanning directory: {target}\n")
        results = scan_directory(rules, target)
        
        if results:
            for filepath, matches in results.items():
                for match in matches:
                    display_match(filepath, match)
                    total_matches += 1
        else:
            print("No matches found in directory.")
    
    else:
        print(f"Error: '{target}' is not a file or directory")
        sys.exit(1)
    
    # Résumé
    print(f"\n{'=' * 60}")
    print(f"=== Summary ===")
    print(f"Target: {target}")
    print(f"Matches: {total_matches}")
    
    # Export
    if args.output:
        export_json(args.output, results, str(target))


if __name__ == "__main__":
    main()
