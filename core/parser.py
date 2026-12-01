"""
parser.py
-----------
Turns nmap's raw stdout text (as captured by stdout) into structured
data: which hosts were up, which ports were open and a symmary line

nmap's XML output (-oX) would be more robust long term, but executor.py
currently invokes nmap without -oX and captures plain stdout. Rather than
change that right now, this parser works well with what we already have.
If nmap's default text-output format ever changes with versions, then
this would be the place that needs updating.

Public entry point: parse_nmap_output(stdout: str) -> dict
"""

import re


# "Nmap scan report for localhost (127.0.0.1)"
# "Nmap scan report for 192.168.1.1

HOST_LINE_RE = re.compile(
    r"^Nmap scan report for\s+(?:(?P<hostname>\S+)\s+\((?P<ip_in_parens>[\d.:a-fA-F]+)\)|(?P<ip_only>[\d.:a-fA-F]+))$"
)

# "Host is up." / "Host is up (0.0027s latency)
STATUS_LINE_RE = re.compile(
    r"^Host is (?P<status>up|down)(?:\s*\((?P<latency>[\d.]+)s latency\))?\.?$"
)

# "135/tcp open msrpc" / 80/tcp open http Apache httpd 2.4.41
PORT_LINE_RE = re.compile(
    r"^(?P<port>\d+)/(?P<protocol>tcp|udp)\s+(?P<state>\S+)\s+(?P<service>\S+)(?:\s+(?P<version>.+))?$"
)

# Nmap done : 1 IP address (1 host up) scanned in 1.10 seconds
SUMMARY_LINE_RE = re.compile(
    r"^Nmap done:\s+(?P<total>\d+)\s+IP address(?:es)?\s+\((?P<up>\d+)\s+host(?:s)?\s+up\)\s+scanned in\s+(?P<seconds>[\d.]+)\s+seconds$"
)

# "Not Shown: 97 closed tcp ports (conn-refused)"
NOT_SHOWN_RE = re.compile(
    r"^Not shown:\s+(?P<count>\d+)\s+(?P<state>\S+)\s+(?P<protocol>tcp|udp)\s+ports"
)


def parse_nmap_output(stdout: str) -> dict:

    if not stdout or not stdout.strip():
        return {"hosts": [], "summary": None}

    hosts = []
    current_host = None
    summary = None

    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        host_match = HOST_LINE_RE.match(line)
        if host_match:
            # starting a new host block - flushing the old one
            if current_host is not None:
                hosts.append(current_host)
            if host_match.group("ip_in_parens"):
                ip = host_match.group("ip_in_parens")
                hostname = host_match.group("hostname")
            else:
                ip = host_match.group("ip_only")
                hostname = None

            current_host = {
                "ip": ip,
                "hostname": hostname,
                "status": None,
                "latency_seconds": None,
                "ports": [],
                "not_shown": None
            }
            continue

        status_match = STATUS_LINE_RE.match(line)
        if current_host and status_match is not None:
            current_host["status"] = status_match.group("status")
            latency = status_match.group("latency")
            current_host["latency_seconds"] = float(latency) if latency else None
            continue

        not_shown_match = NOT_SHOWN_RE.match(line)
        if current_host and not_shown_match is not None:
            current_host["not_shown"] ={
                "count": int(not_shown_match.group("count")),
                "state": not_shown_match.group("state"),
                "protocol": not_shown_match.group("protocol")

            }
            continue

        port_match = PORT_LINE_RE.match(line)
        if current_host and port_match is not None:
            current_host["ports"].append({
                "port": int(port_match.group("port")),
                "protocol": port_match.group("protocol"),
                "state": port_match.group("state"),
                "service": port_match.group("service"),
                "version": port_match.group("version")
            })
            continue

        summary_match = SUMMARY_LINE_RE.match(line)
        if summary_match and current_host is not None:
            if summary_match:
                summary = {
                    "hosts_scanned": int(summary_match.group("total")),
                    "hosts_up": int(summary_match.group("up")),
                    "scan_time_seconds": float(summary_match.group("seconds"))
                }
                continue

        # All other lines are intentionally ignored
        # If parsing seems to be missing data you expect, this is the
        # first place to check - add a pattern above for the new line type

    if current_host is not None:
        hosts.append(current_host)

    return {"hosts": hosts, "summary": summary}

def get_open_ports(parsed: dict) -> list:
    """
    Convenience helper: flatten every open port across all the hosts into
    a single list of dict, each tagged with which host it belongs to.
    Useful for quick "what's open" summaries without walking the nested structure yourself
    """
    open_ports = []
    for host in parsed.get("hosts", []):
        for port in host.get("ports", []):
            if port["state"] == "open":
                open_ports.append({
                    "ip": host["ip"],
                    "hostname": host["hostname"],
                    **port,
                })
    return open_ports