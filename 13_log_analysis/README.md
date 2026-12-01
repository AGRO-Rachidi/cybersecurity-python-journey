# Analyseur de logs multi-format

Cet outil analyse des fichiers de logs dans différents formats. Il détecte automatiquement si le contenu ressemble à des logs SSH, Apache ou firewall, puis extrait les informations utiles.

Il peut retrouver des adresses IP, des emails, des URL et des timestamps présents dans les logs, ainsi que certains champs propres à chaque format.

## Pré-requis

Aucune bibliothèque externe n'est nécessaire : seul le Python standard est utilisé.

## Utilisation

```bash
python3 log_analyzer.py <logfile> [--format ssh|apache|firewall|unknown]
```

Exemple :

```bash
python3 log_analyzer.py access.log --format apache
```

## Détection automatique

Si aucun format n'est donné, l'outil essaie de reconnaître le fichier en examinant son contenu. Il utilise un vote majoritaire :

- chaque ligne reçoit des points selon les mots ou motifs correspondant à SSH, Apache ou firewall ;
- le format avec le plus de points est retenu ;
- si aucun format ne se démarque, le fichier est considéré comme inconnu.

La détection automatique évite d'avoir à préciser le format à chaque fois, mais elle reste basée sur des motifs simples.

## Forcer un format

L'option `--format` permet d'éviter la détection automatique :

```bash
python3 log_analyzer.py auth.log --format ssh
```

Les formats disponibles sont :

- `ssh`
- `apache`
- `firewall`
- `unknown`

L'utilisation de `unknown` désactive l'analyse spécifique et conserve seulement l'extraction des éléments universels.

## Exemples de sortie

### Logs SSH

```text
Format détecté : ssh

Adresses IP :
192.168.1.42
10.0.0.8

Timestamps :
2026-11-30 18:24:12
2026-11-30 18:25:03

Champs SSH :
- Utilisateur : admin
- Échec de connexion : 2
- Port : 22
```

### Logs Apache

```text
Format détecté : apache

Adresses IP :
203.0.113.25
198.51.100.14

URLs :
/login
/admin

Timestamps :
2026-11-30 18:30:21
2026-11-30 18:31:46

Champs Apache :
- Code HTTP : 404
- Méthode : GET
- Ressource : /login
- Navigateur : curl/8.4.0
```

### Logs firewall

```text
Format détecté : firewall

Adresses IP :
10.0.0.15
203.0.113.80

Timestamps :
2026-11-30 18:40:05
2026-11-30 18:41:22

Champs firewall :
- Action : DENY
- Port source : 49152
- Port destination : 22
- Protocole : TCP
```

## Ce que j'ai appris

J'ai appris à reconnaître un format de log à partir de motifs réguliers, sans avoir besoin d'une vraie bibliothèque d'analyse. J'ai aussi compris qu'une détection automatique peut se tromper si plusieurs formats ressemblent au même contenu.

Construire cet outil m'a obligé à séparer deux types d'informations : les éléments que tous les logs peuvent contenir, comme une adresse IP, et les champs propres à chaque format, comme le code HTTP d'Apache ou l'action d'un firewall.

## Limites

Les patterns utilisés sont spécifiques à chaque format. Certains fichiers avec des variations de syntaxe peuvent ne pas être bien détectés.

Lorsqu'un format est inconnu, l'outil ne peut faire que l'extraction universelle : adresses IP, emails, URL et timestamps.
