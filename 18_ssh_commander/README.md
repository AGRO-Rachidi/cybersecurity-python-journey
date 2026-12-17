# Exécution de commandes SSH à distance

Cet outil se connecte à un serveur SSH et exécute une ou plusieurs commandes. Il supporte l'authentification par clé SSH (recommandé) ou par mot de passe (demandé interactivement).

C'est utile pour l'administration système automatisée et les tests de sécurité sur des machines autorisées.

## Pré-requis

- `pip install paramiko`
- Un serveur SSH accessible (machine que vous possédez ou autorisation écrite)
- Le serveur doit être dans `~/.ssh/known_hosts` (sinon `RejectPolicy` refuse la connexion)

## Usage

```bash
# Avec clé SSH (recommandé)
python3 ssh_commander.py <host> <user> --key ~/.ssh/id_ed25519 "ls -la"

# Avec mot de passe (demandé interactivement)
python3 ssh_commander.py <host> <user> "ls -la"

# Mode batch (fichier de commandes)
python3 ssh_commander.py <host> <user> --key ~/.ssh/id_ed25519 --file commands.txt
```

## Sécurité

- `RejectPolicy()` : refuse les clés SSH inconnues (protection MITM)
- `load_system_host_keys()` : utilise `~/.ssh/known_hosts`
- Mot de passe demandé **interactivement** (`getpass`) — pas dans `ps aux`, pas dans l'historique shell
- Clé SSH recommandée (pas de mot de passe en clair)
- Pas de credentials dans le code

Pour ajouter un serveur à `known_hosts` :
```bash
ssh-keyscan -H <host> >> ~/.ssh/known_hosts
```

## Ce que l'outil fait

1. Charge les clés connues du système (`~/.ssh/known_hosts`)
2. Se connecte avec `RejectPolicy()` (refuse les inconnues)
3. Exécute une commande ou un fichier de commandes
4. Affiche stdout, stderr, exit code
5. Ferme la connexion proprement (`try/finally`)

## Exemple de sortie

```
=== SSH Commander ===
Target: admin@192.168.1.10:22

⚠️  N'utilisez que sur des machines autorisées.
✅ Connected to 192.168.1.10

$ ls -la
============================================================
--- stdout ---
total 24
drwxr-xr-x 2 admin admin 4096 Jan 15 10:23 .
drwxr-xr-x 3 root  root  4096 Jan 15 10:20 ..
-rw-r--r-- 1 admin admin  220 Jan 15 10:23 .bash_logout

Exit code: 0

🔌 Connection closed.
```

## Ce que j'ai appris en le construisant

- `paramiko` — SSH depuis Python
- `SSHClient` + `connect()` — connexion (clé ou mot de passe)
- `exec_command()` — exécuter une commande
- `stdout.read().decode()` — lire la sortie
- `RejectPolicy()` — protection MITM
- `getpass` — mot de passe interactif
- `try/finally` — toujours fermer la connexion
- Mode batch avec `--file`

## Limites

- Ne remplace pas `ansible` ou `fabric` pour l'automatisation à grande échelle
- Pas de transfert de fichiers (SFTP) — utiliser `scp` ou `paramiko` SFTP
- Pas de gestion de clés SSH (génération, rotation)
