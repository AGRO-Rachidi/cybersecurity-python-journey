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

Pour chaque fichier, l'outil affiche d'abord le format, puis les IP, emails et URL trouvés. Viennent ensuite les champs propres au format.

### Logs SSH (extrait)

```text
=== Top Users (SSH) ===
admin                          2
test                           1
agro                           1

=== Status Distribution (SSH) ===
FAILED                         3
ACCEPTED                       1

=== Top Ports (SSH) ===
50122                          1
50123                          1
50124                          1
40022                          1
```

### Logs Apache (extrait)

```text
=== HTTP Methods (Apache) ===
GET                            3

=== Status Codes (Apache) ===
404                            2
200                            1

=== Top Paths (Apache) ===
/admin                         1
/login.php                     1
/index.html                    1
```

### Logs firewall (extrait)

```text
=== Top Source IPs (Firewall) ===
203.0.113.7                    1

=== Top Dest IPs (Firewall) ===
192.168.1.2                    1

=== Protocols (Firewall) ===
TCP                            1

=== Top Ports (Firewall) ===
22                             1
```

## Ce que j'ai appris

J'ai appris à reconnaître un format de log à partir de motifs réguliers, sans avoir besoin d'une vraie bibliothèque d'analyse. J'ai aussi compris qu'une détection automatique peut se tromper si plusieurs formats ressemblent au même contenu.

Construire cet outil m'a obligé à séparer deux types d'informations : les éléments que tous les logs peuvent contenir, comme une adresse IP, et les champs propres à chaque format, comme le code HTTP d'Apache ou le port visé dans un log de firewall.

## Limites

Les patterns utilisés sont spécifiques à chaque format. Certains fichiers avec des variations de syntaxe peuvent ne pas être bien détectés.

Lorsqu'un format est inconnu, l'outil ne peut faire que l'extraction universelle : adresses IP, emails, URL et timestamps.
