import re
import sys


def parse_syslog(line):
    """Parse la structure syslog de base."""
    pattern = (
        r"(?P<date>\d{4}-\d{2}-\d{2})\s+"
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"(?P<level>\w+)\s+"
        r"(?P<process>\w+)\[(?P<pid>\d+)\]:\s+"
        r"(?P<message>.+)"
    )
    m = re.match(pattern, line)
    if m:
        return m.groupdict()
    return None


def parse_kernel(line):
    """Parse la structure kernel/UFW de base."""
    pattern = (
        r"(?P<date>\d{4}-\d{2}-\d{2})\s+"
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"(?P<level>\w+)\s+"
        r"(?P<process>kernel):\s+"
        r"(?P<message>.+)"
    )
    m = re.match(pattern, line)
    if m:
        return m.groupdict()
    return None


def parse_system_log(line):
    """
    Parse les vrais journaux Linux (/var/log/auth.log, /var/log/ufw.log...).
    Deux formes de date possibles :
      - récente  : 2026-12-05T03:12:01.123456+01:00
      - ancienne : Dec  5 03:12:01
    """
    pattern = (
        r"(?:(?P<date>\d{4}-\d{2}-\d{2})T(?P<time>\d{2}:\d{2}:\d{2})\S*"
        r"|(?P<old_date>[A-Z][a-z]{2}\s+\d{1,2})\s+(?P<old_time>\d{2}:\d{2}:\d{2}))\s+"
        r"(?P<host>\S+)\s+"
        r"(?P<process>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s+"
        r"(?P<message>.+)"
    )
    m = re.match(pattern, line)
    if not m:
        return None

    result = m.groupdict()
    # Une seule des deux formes de date est remplie : je garde celle-là.
    old_date = result.pop("old_date")
    old_time = result.pop("old_time")
    result["date"] = result["date"] or old_date
    result["time"] = result["time"] or old_time
    # Ces journaux n'indiquent pas de niveau (INFO, WARNING...).
    result["level"] = "-"
    return result


def extract_ssh_fields(message):
    """Extrait user, ip, port d'un message SSH. Retourne {} si pas SSH."""
    # Cas : Failed password for [invalid user] USER from IP port PORT
    #       Invalid user USER from IP port PORT
    # \S+ et pas \w+ : un nom peut contenir un tiret ou un point (www-data).
    m = re.search(
        r"(?:for (?:invalid user )?|Invalid user )(?P<user>\S+)\s+from\s+"
        r"(?P<ip>\S+)\s+"
        r"port\s+(?P<port>\d+)",
        message,
    )
    if m:
        return m.groupdict()
    return {}


def extract_ufw_fields(message):
    """Extrait src, dst, proto, dpt d'un message UFW. Retourne {} si pas UFW."""
    # Cas : [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=X.X.X.X DST=Y.Y.Y.Y PROTO=TCP DPT=22
    if "[UFW" not in message:
        return {}
    fields = {}
    m = re.search(r"SRC=(?P<src>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", message)
    if m:
        fields["src_ip"] = m.group("src")
    m = re.search(r"DST=(?P<dst>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})", message)
    if m:
        fields["dst_ip"] = m.group("dst")
    m = re.search(r"PROTO=(?P<proto>\w+)", message)
    if m:
        fields["proto"] = m.group("proto")
    m = re.search(r"DPT=(?P<dpt>\d+)", message)
    if m:
        fields["dst_port"] = m.group("dpt")
    return fields


def parse_log_line(line):
    """Essaie chaque parser. Enrichit avec les champs extraits du message."""
    result = parse_syslog(line)
    if result:
        result.update(extract_ssh_fields(result["message"]))
        return result

    result = parse_kernel(line)
    if result:
        result.update(extract_ufw_fields(result["message"]))
        return result

    result = parse_system_log(line)
    if result:
        if result["process"] == "kernel":
            result.update(extract_ufw_fields(result["message"]))
        elif result["process"].startswith("sshd"):
            result.update(extract_ssh_fields(result["message"]))
        return result

    return None


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 log_parser.py <logfile>")
        sys.exit(1)

    filename = sys.argv[1]

    try:
        with open(filename, "r") as f:
            parsed = 0
            failed = 0
            for line in f:
                line = line.strip()
                if not line:
                    continue

                result = parse_log_line(line)

                if result:
                    parsed += 1
                    # Affichage : champs principaux + champs extraits
                    base = f"[{result['level']}] {result['date']} {result['time']} {result['process']}"
                    if "user" in result:
                        base += f" user={result['user']} ip={result['ip']} port={result['port']}"
                    if "src_ip" in result:
                        base += f" src={result['src_ip']} dst={result.get('dst_ip', '-')}"
                        # Un ping (ICMP) n'a pas de port : get() évite une erreur.
                        base += f" proto={result.get('proto', '-')} dpt={result.get('dst_port', '-')}"
                    print(base)
                else:
                    failed += 1
                    print(f"UNPARSED: {line}")

        print(f"\nSummary: {parsed} parsed, {failed} failed")

    except FileNotFoundError:
        print(f"Error: file '{filename}' not found")
        sys.exit(1)
    except PermissionError:
        print(f"Error: permission denied for '{filename}'")
        sys.exit(1)


if __name__ == "__main__":
    main()