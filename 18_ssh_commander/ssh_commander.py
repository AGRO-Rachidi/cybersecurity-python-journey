"""
ssh_commander.py — Exécution de commandes SSH à distance (v2 - sécurisé)

Se connecte à un serveur SSH et exécute une ou plusieurs commandes.
Supporte l'authentification par clé SSH (recommandé) ou mot de passe.

SÉCURITÉ:
  - RejectPolicy() : refuse les clés SSH inconnues (protection MITM)
  - load_system_host_keys() : utilise les clés connues du système
  - Mot de passe demandé interactivement si non fourni (pas dans ps aux)
  - Recommandation : utiliser une clé SSH plutôt qu'un mot de passe

Usage:
    python3 ssh_commander.py <host> <user> --key ~/.ssh/id_ed25519 "ls -la"
    python3 ssh_commander.py <host> <user> "ls -la"           # mot de passe interactif
    python3 ssh_commander.py <host> <user> --file commands.txt

Exemples:
    python3 ssh_commander.py 192.168.1.10 admin --key ~/.ssh/id_ed25519 "whoami"
    python3 ssh_commander.py 192.168.1.10 admin --file commands.txt

AVERTISSEMENT LÉGAL:
    Se connecter en SSH à une machine qui n'est pas la vôtre sans
    autorisation explicite est illégal. Utilisez uniquement sur
    des machines que vous possédez ou pour lesquelles vous avez
    une autorisation écrite.

Pré-requis:
    pip install paramiko
"""

import sys
import argparse
import getpass
import paramiko


# ============================================================
# CONNEXION SSH (SÉCURISÉE)
# ============================================================

def connect_ssh(host, user, port=22, password=None, key_file=None, timeout=10):
    """
    Se connecte à un serveur SSH avec vérification de la clé serveur.
    
    SÉCURITÉ:
      - RejectPolicy() : refuse les clés SSH inconnues
      - load_system_host_keys() : charge ~/.ssh/known_hosts
    
    Si le serveur n'est pas dans known_hosts, la connexion échoue.
    Pour ajouter un serveur : ssh-keyscan -H <host> >> ~/.ssh/known_hosts
    """
    client = paramiko.SSHClient()
    
    # Charger les clés connues du système (~/.ssh/known_hosts)
    client.load_system_host_keys()
    
    # Refuser les clés inconnues (protection MITM)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    
    try:
        if key_file:
            # Authentification par clé SSH (recommandé)
            client.connect(
                hostname=host,
                port=port,
                username=user,
                key_filename=key_file,
                timeout=timeout
            )
        elif password:
            # Authentification par mot de passe
            client.connect(
                hostname=host,
                port=port,
                username=user,
                password=password,
                timeout=timeout
            )
        else:
            raise ValueError("Either --key or password must be provided")
        
        return client
    
    except paramiko.AuthenticationException:
        print(f"Error: authentication failed for {user}@{host}")
        sys.exit(1)
    except paramiko.SSHException as e:
        print(f"Error: SSH error: {e}")
        print("If the host key is unknown, add it with:")
        print(f"  ssh-keyscan -H {host} >> ~/.ssh/known_hosts")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


# ============================================================
# EXÉCUTION DE COMMANDES
# ============================================================

def run_command(client, command, timeout=30):
    """Exécute une commande sur le serveur SSH."""
    try:
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout)
        
        output = stdout.read().decode("utf-8", errors="ignore")
        error = stderr.read().decode("utf-8", errors="ignore")
        exit_code = stdout.channel.recv_exit_status()
        
        return {
            "stdout": output,
            "stderr": error,
            "exit_code": exit_code,
        }
    except Exception as e:
        return {
            "stdout": "",
            "stderr": f"Error: {e}",
            "exit_code": -1,
        }


def display_result(command, result):
    """Affiche le résultat d'une commande."""
    print(f"\n{'=' * 60}")
    print(f"$ {command}")
    print(f"{'=' * 60}")
    
    if result["stdout"]:
        print(f"\n--- stdout ---")
        print(result["stdout"].rstrip())
    
    if result["stderr"]:
        print(f"\n--- stderr ---")
        print(result["stderr"].rstrip())
    
    print(f"\nExit code: {result['exit_code']}")


# ============================================================
# EXÉCUTION DEPUIS UN FICHIER
# ============================================================

def run_from_file(client, filename):
    """Lit un fichier de commandes et les exécute une par une."""
    try:
        with open(filename, "r") as f:
            commands = [line.strip() for line in f if line.strip()]
    except FileNotFoundError:
        print(f"Error: file '{filename}' not found")
        sys.exit(1)
    
    print(f"Running {len(commands)} command(s) from {filename}...\n")
    
    for i, cmd in enumerate(commands, 1):
        print(f"\n[{i}/{len(commands)}] {cmd}")
        result = run_command(client, cmd)
        display_result(cmd, result)


# ============================================================
# MAIN
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="Exécute des commandes SSH à distance",
        epilog="AVERTISSEMENT: n'utilisez que sur des machines autorisées."
    )
    
    parser.add_argument("host", help="Adresse IP ou hostname du serveur")
    parser.add_argument("user", help="Nom d'utilisateur SSH")
    parser.add_argument("--port", type=int, default=22, help="Port SSH (défaut: 22)")
    parser.add_argument("--key", help="Chemin vers la clé SSH privée (recommandé)")
    parser.add_argument("--file", help="Fichier contenant les commandes")
    parser.add_argument("--timeout", type=int, default=30, help="Timeout par commande (défaut: 30s)")
    parser.add_argument("command", nargs="?", help="Commande à exécuter")
    
    args = parser.parse_args()
    
    if not args.command and not args.file:
        parser.error("Either a command or --file must be provided")
    
    print(f"=== SSH Commander ===")
    print(f"Target: {args.user}@{args.host}:{args.port}")
    print(f"\n⚠️  N'utilisez que sur des machines autorisées.")
    
    # Demander le mot de passe interactivement si pas de clé
    password = None
    if not args.key:
        password = getpass.getpass(f"Password for {args.user}@{args.host}: ")
    
    # Connexion
    client = connect_ssh(
        host=args.host,
        user=args.user,
        port=args.port,
        password=password,
        key_file=args.key,
        timeout=10
    )
    
    print(f"✅ Connected to {args.host}")
    
    try:
        if args.file:
            run_from_file(client, args.file)
        else:
            result = run_command(client, args.command, timeout=args.timeout)
            display_result(args.command, result)
    finally:
        client.close()
        print(f"\n🔌  Connection closed.")


if __name__ == "__main__":
    main()
