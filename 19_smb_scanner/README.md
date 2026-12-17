# Scanner SMB

Cet outil détecte et analyse les services SMB (Server Message Block) sur un serveur : informations serveur, liste des partages, test d'accès, et détection de vulnérabilités connues (SMBv1, null session).

C'est utile en cybersécurité pour la reconnaissance Active Directory et la détection de mauvaises configurations.

## AVERTISSEMENT LÉGAL

Scanner un serveur SMB qui n'est pas le vôtre sans autorisation explicite est illégal. En France, article 323-1 du Code pénal : 3 ans de prison + 100 000€ d'amende. Utilisez uniquement sur des machines que vous possédez ou pour lesquelles vous avez une autorisation écrite.

## Pré-requis

- `pip install impacket`
- Un serveur SMB de test (VM Windows, container Samba, ou machine autorisée)

## Usage

```bash
# Null session (anonyme)
python3 smb_scanner.py 192.168.1.10

# Avec credentials
python3 smb_scanner.py 192.168.1.10 --user admin --password secret --domain CORP

# Export JSON
python3 smb_scanner.py 192.168.1.10 --user admin --password secret --output report.json
```

## Ce que l'outil fait

1. Se connecte au serveur SMB (null session ou credentials)
2. Extrait les informations serveur : OS, hostname, version SMB (dialect)
3. Liste les partages SMB (ADMIN$, C$, IPC$, Users, etc.)
4. Teste l'accès à chaque partage (lecture)
5. Détecte les vulnérabilités :
   - SMBv1 (obsolète, vulnérable à EternalBlue/WannaCry)
   - Null session (accès anonyme)
   - Partages accessibles sans authentification
6. Exporte le rapport en JSON ou CSV

## Exemple de sortie

```
=== SMB Scanner ===
Target: 192.168.1.10

⚠️  N'utilisez que sur des machines autorisées.
✅ Connected to 192.168.1.10

=== Server Info ===
  OS:       Windows Server 2019
  Hostname: SERVER01
  Dialect:  SMB 3.1.1
  Guest:    False

=== Shares (5) ===
  ADMIN$        (disk    ) - denied
  C$            (disk    ) - denied
  IPC$          (IPC     ) - accessible
  Users         (disk    ) - accessible
  Share         (disk    ) - accessible

=== Vulnerabilities (1) ===
  ⚠️  [MEDIUM] Null session / Guest access
     The server allows anonymous/guest access to SMB.

🔌 Connection closed.
```

## Ce que j'ai appris en le construisant

- `impacket` — protocoles Windows (SMB)
- `SMBConnection` — connexion SMB
- `login()` — authentification (user/password ou null session)
- `listShares()` — lister les partages
- `listPath()` — tester l'accès
- `getDialect()` — version SMB (détection SMBv1)
- `isGuestSession()` — détection null session
- Détection de vulnérabilités (SMBv1, null session)
- Export JSON/CSV

## Limites

- Ne remplace pas `enum4linux`, `smbclient`, `nmap --script smb-enum-shares`
- Pas d'énumération d'utilisateurs (RID cycling) — trop invasif pour un exercice
- Pas de détection d'EternalBlue (MS17-010) — utiliser `nmap --script smb-vuln-ms17-010`
- Pas de test d'écriture sur les partages
