# Scanner YARA

Cet outil scanne des fichiers (ou des dossiers) avec des règles YARA pour détecter des patterns de malware. YARA est le langage de règles utilisé par tous les antivirus et SOC.

C'est utile en cybersécurité pour la détection de malware par patterns (strings, bytes, regex) et le threat hunting.

## Pré-requis

- `pip install yara-python`
- Des règles YARA (5 règles par défaut incluses, ou fichier `.yar` personnalisé)

## Usage

```bash
python3 yara_scanner.py <file>
python3 yara_scanner.py <file> --rules rules.yar
python3 yara_scanner.py <directory> --rules rules.yar
python3 yara_scanner.py <file> --output report.json
```

## Ce que l'outil fait

1. Compile les règles YARA (fichier `.yar` ou 5 règles par défaut)
2. Scanne un fichier ou un dossier (récursivement)
3. Affiche les matches : règle, tags, métadonnées
4. Exporte le rapport en JSON

## Les 5 règles par défaut

- **EICAR_Test** — détecte le faux virus EICAR
- **PE_Executable** — détecte les exécutables Windows (header MZ)
- **Suspicious_PowerShell** — détecte PowerShell encodé
- **Suspicious_Base64** — détecte les longues chaînes base64
- **Suspicious_URL** — détecte les URLs

## Exemple de sortie

```
=== YARA Scanner ===
Target: eicar.com

⚠️  Scannez uniquement vos propres fichiers.
Loaded default rules (5 rules)

Scanning file: eicar.com

[MATCH] eicar.com
  Rule: EICAR_Test
  Meta:
    description: EICAR antivirus test file
    severity: high
    author: standard test

=== Summary ===
Target: eicar.com
Matches: 1
```

## Exemple de règle YARA personnalisée

```
rule My_Custom_Rule {
    meta:
        description = "Detect my test pattern"
        severity = "high"
    strings:
        $a = "SUPER_SECRET_PATTERN"
    condition:
        $a
}
```

## Ce que j'ai appris en le construisant

- `yara-python` — compilation et scan de règles YARA
- `yara.compile()` — compiler des règles (fichier ou string)
- `rules.match()` — scanner un fichier
- `Match` objects — rule, tags, meta
- Règles par défaut + règles personnalisées
- Scan récursif avec `Path.rglob()`
- Export JSON

## Limites

- YARA n'est pas un antivirus — c'est un outil de détection par patterns
- Les règles par défaut sont basiques (5 règles)
- Pas de scan en mémoire (processus)
- Ne remplace pas `clamav`, `yara` CLI, ou `VirusTotal`

## Note sur les regex YARA

YARA a ses propres règles de regex. Le `/` dans une regex doit être échappé (`\/`) ou contourné avec `.` (qui matche n'importe quel caractère). C'est différent de Python.
