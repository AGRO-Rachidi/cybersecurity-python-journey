## 🎯 Pitch

21 outils Python pour apprendre la cybersécurité : analyse de logs, classification d'IP, scan de ports, détection de malware (VirusTotal + YARA), capture de paquets, SMB/SSH. Chaque outil est un script autonome avec son README.

**Pour qui ?** Analystes SOC juniors, pentesters débutants, apprenants en cybersécurité.

**Ce que ça couvre :** fondamentaux Python → CLI → fichiers → regex → réseau → API → web scraping → asyncio → analyse de logs → détection de malware → SMB/SSH → YARA.

## 🚀 Exemple rapide

```bash
# Analyse de logs multi-format
python3 13_log_analysis/log_analyzer.py logs_fictifs.log

# Détection de malware par hash + VirusTotal
python3 16_malware_detection/malware_detector.py suspicious.exe

# Capture et analyse de paquets
sudo python3 17_packet_sniffer/packet_sniffer.py --count 50

# Scanner YARA
python3 20_yara_scanner/yara_scanner.py eicar.com
```

# Cybersecurity Python Journey

Mon carnet d'apprentissage de Python orienté cybersécurité.
Je documente tout ici : exercices, scripts, erreurs, corrections.

L'objectif : construire au fil des semaines de petits outils concrets
pour progresser vers un profil analyste SOC (Security Operations Center).

## Comment lire ce dépôt

- Chaque dossier numeroté correspond à un sujet.
- Chaque dossier contient un `README.md` qui explique ce qu'il y a dedans.
- Les notebooks `.ipynb` sont mes notes de travail, avec les erreurs et corrections.

---

## Progression

### Semaine 1 — Fondamentaux Python

**Fichiers :**
- [`01_fundamentals/week1.ipynb`](01_fundamentals/week1.ipynb) — notebook de travail
- [`01_fundamentals/README.md`](01_fundamentals/README.md) — notes

**Sujets couverts :**
- Variables et types (`str`, `int`, `bool`, `None`)
- Listes, tuples, dictionnaires
- Conditions et boucles (`if/elif/else`, `for`, `while`, `break`, `continue`)
- Fonctions (`def`, `return`, paramètres)
- Chaînes de caractères (`strip`, `split`, slicing, f-strings)
- Lecture et écriture de fichiers (`with open(...)`)
- Premiers pas en regex avec `re` (`findall`, `search`)
- Mini-outil : détection de brute-force dans un fichier de log (compte les FAILED par IP, seuil 3)

### Semaine 2 — Outils en ligne de commande

**Fichiers :**
- [`02_cli_tools/README.md`](02_cli_tools/README.md) — documentation des outils CLI
- [`02_cli_tools/ip_report.py`](02_cli_tools/ip_report.py) — analyse de logs IP
- [`02_cli_tools/ip_classifiers.py`](02_cli_tools/ip_classifiers.py) — classification d'IP
- [`02_cli_tools/week2.ipynb`](02_cli_tools/week2.ipynb) — notebook de travail
- [`03_networking/README.md`](03_networking/README.md) — documentation du scanner TCP
- [`03_networking/mini_scanner.py`](03_networking/mini_scanner.py) — scanner TCP localhost

**Sujets couverts :**
- `sys.argv` — arguments en ligne de commande
- `sys.exit()` — codes de sortie
- `if __name__ == "__main__"` — point d'entrée
- `ipaddress` — validation et classification d'IP (private/public/loopback/invalid)
- JSON (`json.dump`, `json.load`)
- CSV (`csv.DictWriter`)
- `try/except` — gestion d'erreurs (`FileNotFoundError`, `PermissionError`, `CalledProcessError`)
- `socket` — créer une socket TCP, timeout, `connect_ex`, scanner des ports sur localhost

**Outils construits :**
- `ip_report.py` : lit un log, extrait les IPs, les classe, produit 3 rapports (txt, json, csv)
- `ip_classifiers.py` : module réutilisable pour valider et classer une IP
- `mini_scanner.py` : teste si des ports TCP sont ouverts sur `127.0.0.1`

### Semaine 3 — Outils système et web

**Fichiers :**
- [`05_hashing/README.md`](05_hashing/README.md) — documentation du hachage de fichiers
- [`05_hashing/file_hasher.py`](05_hashing/file_hasher.py) — SHA256 d'un fichier
- [`06_file_system/README.md`](06_file_system/README.md) — documentation des outils système
- [`06_file_system/log_finder.py`](06_file_system/log_finder.py) — trouve tous les `.log`
- [`06_file_system/cmd_runner.py`](06_file_system/cmd_runner.py) — exécute une commande système
- [`07_regex_advanced/README.md`](07_regex_advanced/README.md) — documentation du parsing de logs
- [`07_regex_advanced/log_parser.py`](07_regex_advanced/log_parser.py) — parse des logs syslog et kernel
- [`08_http/README.md`](08_http/README.md) — documentation de la vérification HTTP
- [`08_http/url_checker.py`](08_http/url_checker.py) — vérifie les headers de sécurité d'un site

**Sujets couverts :**
- `hashlib` — SHA256, lecture de fichier par blocs
- `pathlib` — parcours récursif (`rglob`), `Path.stat()`
- `subprocess` — exécuter des commandes, capturer sortie, gérer erreurs
- Regex avancée — groupes nommés `(?P<name>...)`, `groupdict()`, groupes non-capturants `(?:...)`
- `requests` — requêtes HTTP, status, headers, cookies, redirections
- `ssl` — certificat TLS

**Outils construits :**
- `file_hasher.py` : calcule le SHA256 d'un fichier par blocs (validé contre `sha256sum`)
- `log_finder.py` : trouve tous les `.log` d'une arborescence avec taille et hash
- `cmd_runner.py` : wrapper autour de `subprocess.run`, affiche sortie et code de retour
- `log_parser.py` : parse des logs syslog, kernel, SSH et UFW en un dict structuré
- `url_checker.py` : analyse une URL (status, 6 headers de sécurité, cookies, redirections, certificat TLS)

### Semaine 4 — Intégrité, API, scraping et asyncio

**Fichiers :**
- [`09_integrity/integrity_checker.py`](09_integrity/integrity_checker.py) — vérifie les fichiers avec leurs hash SHA256
- [`09_integrity/README.md`](09_integrity/README.md) — documentation du vérificateur d'intégrité
- [`10_api/vt_lookup.py`](10_api/vt_lookup.py) — consulte des hash ou des URL sur VirusTotal
- [`10_api/README.md`](10_api/README.md) — documentation du client API VirusTotal
- [`11_web_scraping/web_scraper.py`](11_web_scraping/web_scraper.py) — extrait les liens d'une page web
- [`11_web_scraping/README.md`](11_web_scraping/README.md) — documentation du scraper
- [`12_async/async_scanner.py`](12_async/async_scanner.py) — scanner TCP asynchrone pour localhost
- [`12_async/README.md`](12_async/README.md) — documentation du scanner asynchrone

**Sujets couverts :**
- Vérification d'intégrité par comparaison de hash SHA256
- Variables d'environnement et gestion des clés API
- Requêtes API avec `requests` et traitement de réponses JSON
- Encodage base64 URL-safe pour les recherches d'URL
- Limites de requêtes avec pause entre les appels
- Extraction de liens HTML avec BeautifulSoup
- Programmation asynchrone avec `asyncio`, `async`/`await` et `asyncio.gather()`
- Timeout de connexions TCP avec `asyncio.wait_for()`

**Outils construits :**
- `integrity_checker.py` : charge un fichier témoin puis compare chaque hash avec les fichiers trouvés dans un dossier
- `vt_lookup.py` : prend un hash, un fichier de hash ou une URL et affiche les résultats VirusTotal
- `web_scraper.py` : récupère une page web et affiche les liens qu'elle contient
- `async_scanner.py` : teste plusieurs ports TCP en parallèle sur `127.0.0.1`

### Semaine 5 — Analyse de logs et détection

**Fichiers :**
- [`13_log_analysis/README.md`](13_log_analysis/README.md) — analyseur de logs multi-format
- [`13_log_analysis/log_analyzer.py`](13_log_analysis/log_analyzer.py) — analyseur de logs multi-format
- [`14_time_analysis/README.md`](14_time_analysis/README.md) — analyseur temporel de logs
- [`14_time_analysis/time_analyzer.py`](14_time_analysis/time_analyzer.py) — analyseur temporel de logs
- [`15_network_scanner/README.md`](15_network_scanner/README.md) — scanner de réseau local
- [`15_network_scanner/network_scanner.py`](15_network_scanner/network_scanner.py) — scanner de réseau local
- [`16_malware_detection/README.md`](16_malware_detection/README.md) — détecteur de malware par hash avec VirusTotal
- [`16_malware_detection/malware_detector.py`](16_malware_detection/malware_detector.py) — détecteur de malware par hash avec VirusTotal

**Outils construits :**
- `log_analyzer.py` : détecte les formats SSH, Apache ou firewall et extrait des informations des logs
- `time_analyzer.py` : analyse les timestamps, les heures et les jours d'activité, ainsi que l'activité nocturne et hors heures ouvrables
- `network_scanner.py` : recherche les hôtes actifs sur un réseau local autorisé en combinant scan TCP et ping
- `malware_detector.py` : calcule le SHA256 d'un fichier et consulte le verdict correspondant sur VirusTotal

**Compétences travaillées :**
- `collections.Counter` pour compter et regrouper des éléments des logs
- `datetime` pour analyser les timestamps et les périodes d'activité
- `ipaddress` pour parcourir les adresses d'un sous-réseau
- `asyncio` pour tester plusieurs ports TCP en parallèle
- Combinaison d'outils, comme le calcul de hash avec la consultation de VirusTotal

### Semaine 6 — Analyse réseau, SSH, SMB et YARA

**Fichiers :**
- [`17_packet_sniffer/README.md`](17_packet_sniffer/README.md) — capture et analyse de paquets réseau
- [`17_packet_sniffer/packet_sniffer.py`](17_packet_sniffer/packet_sniffer.py) — analyseur de paquets avec détection d'anomalies
- [`18_ssh_commander/README.md`](18_ssh_commander/README.md) — exécution de commandes SSH sécurisée
- [`18_ssh_commander/ssh_commander.py`](18_ssh_commander/ssh_commander.py) — client SSH avec vérification des clés
- [`19_smb_scanner/README.md`](19_smb_scanner/README.md) — reconnaissance et analyse SMB
- [`19_smb_scanner/smb_scanner.py`](19_smb_scanner/smb_scanner.py) — scanner SMB avec détection de vulnérabilités
- [`20_yara_scanner/README.md`](20_yara_scanner/README.md) — détection de malware par règles YARA
- [`20_yara_scanner/yara_scanner.py`](20_yara_scanner/yara_scanner.py) — scanner YARA de fichiers et dossiers

**Sujets couverts :**
- Capture de paquets avec `scapy` et analyse des couches TCP, UDP, DNS et HTTP
- Extraction des flags TCP, du TTL et des requêtes DNS/HTTP
- Détection de scans SYN, FIN, XMAS, NULL, ACK et UDP
- Connexions SSH sécurisées avec `paramiko` et `RejectPolicy`
- Authentification SSH par clé ou mot de passe interactif
- Reconnaissance SMB avec `impacket`, lecture des partages et détection de null session
- Détection de malware par patterns avec règles YARA
- Export des résultats en JSON, CSV ou HTML

**Outils construits :**
- Capture le trafic réseau et détecte les scans, anomalies DNS et activités suspectes
- Se connecte à un serveur SSH autorisé et exécute une commande ou un fichier de commandes
- Énumère les informations serveur et les partages SMB, puis signale les configurations risquées
- Compile des règles YARA et scanne un fichier ou une arborescence

---

## Structure du dépôt

cybersecurity-python-journey/
├── README.md ← ce fichier
├── .gitignore
├── 01_fundamentals/ ← notebook semaine 1
├── 02_cli_tools/ ← ip_report, ip_classifiers, week2
├── 03_networking/ ← mini_scanner
├── 05_hashing/ ← file_hasher
├── 06_file_system/ ← log_finder, cmd_runner
├── 07_regex_advanced/ ← log_parser
├── 08_http/ ← url_checker
├── 09_integrity/ ← integrity_checker
├── 10_api/ ← vt_lookup
├── 11_web_scraping/ ← web_scraper
├── 12_async/ ← async_scanner
├── 13_log_analysis/ ← log_analyzer
├── 14_time_analysis/ ← time_analyzer
├── 15_network_scanner/ ← network_scanner
├── 16_malware_detection/ ← malware_detector
├── 17_packet_sniffer/ ← packet_sniffer
├── 18_ssh_commander/ ← ssh_commander
├── 19_smb_scanner/ ← smb_scanner
└── 20_yara_scanner/ ← yara_scanner


---

## Compétences travaillées

**Python :**
- Structurer un script en fonctions
- Arguments en ligne de commande (`sys.argv`)
- Gestion d'erreurs (`try/except`)
- Lecture/écriture de fichiers (texte, binaire, JSON, CSV)
- Regex simple et avancée
- Modules standards (`hashlib`, `pathlib`, `subprocess`, `socket`, `ssl`, `asyncio`)
- Modules externes (`requests`, `beautifulsoup4`)
- Connexions réseau (TCP, HTTP, TLS)
- Traitement de données JSON provenant d'une API
- Programmation asynchrone

**Cybersécurité :**
- Analyse de logs (extraction, comptage, classification)
- Détection de brute-force (seuil de tentatives échouées)
- Validation et classification d'IP (private/public/loopback/invalid)
- Hachage de fichiers (intégrité, comparaison avec `sha256sum`)
- Vérification d'intégrité de plusieurs fichiers
- Scan de ports sur localhost
- Analyse de fichiers et d'URL avec VirusTotal
- Recherche de liens sur une page web
- Parsing de logs système (syslog, kernel, SSH, UFW)
- Reconnaissance web (headers de sécurité, cookies, TLS)

---

## Roadmap

- [x] Fundamentals (variables, types, listes, tuples, dicts)
- [x] Conditions et boucles
- [x] Fonctions
- [x] Chaînes de caractères
- [x] Lecture/écriture de fichiers
- [x] Regex simple
- [x] CLI (sys.argv, sys.exit)
- [x] `ipaddress` (validation, classification)
- [x] Rapports JSON et CSV
- [x] Gestion d'erreurs (try/except)
- [x] Sockets TCP (scanner localhost)
- [x] Hachage SHA256
- [x] `pathlib` (parcours de fichiers)
- [x] `subprocess` (exécution de commandes)
- [x] Regex avancée (groupes nommés, non-capturants)
- [x] HTTP et reconnaissance web (requests, ssl)
- [x] Hachage avancé (intégrité multi-fichiers)
- [x] API VirusTotal
- [x] Web scraping (BeautifulSoup)
- [x] Programmation asynchrone (asyncio)
- [x] Analyse de logs multi-format
- [x] Analyse temporelle
- [x] Scan réseau local
- [x] Détection de malware par hash + VirusTotal
- [x] Analyse de paquets réseau (`scapy`)
- [x] Administration SSH sécurisée (`paramiko`)
- [x] Reconnaissance SMB (`impacket`)
- [x] Détection de malware par règles YARA

---

## Environnement

- Python 3.13
- Linux (Ubuntu / Debian)
- VS Code
- Packages externes : `requests`, `beautifulsoup4`, `scapy`, `paramiko`, `impacket`, `yara-python`

---

## Notes personnelles

Je progresse lentement mais je refais chaque exercice moi-même.
Les erreurs que j'ai rencontrées sont documentées dans les notebooks.
Cette semaine, j'ai ajouté des outils pour vérifier l'intégrité de fichiers, consulter VirusTotal, extraire des liens web et tester des ports TCP de manière asynchrone.

---

*"Slow is smooth. Smooth is fast."*
