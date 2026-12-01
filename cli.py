"""
 cli.py
 Command-line front end for the nmap agent.
 Flow:
    request -> parse_intent -> target sanity check -> Allowlist.validate
            -> build_command -> (user confirmation) -> run_scan
            -> parse_nmap_output -> summary
Usage (run from the project root, so config/allowlist.yaml is found): python cli.py # interactive chat loop
python cli.py "run a quick scan on localhost" # one-shot
python cli.py --yes "quick scan 127.0.0.1" # skip the y/N prompt
python cli.py --llm-summary # LLM-written summary
"""

import argparse
import sys
from core.allowlist import Allowlist, AllowlistError, TargetNotAllowedError
from core.executor import ExecutionError, run_scan
from core.llm_interface import (LLMError, OllamaProvider, parse_intent, summarize_results,)
from core.parser import get_open_ports, parse_nmap_output
from core.scan_templates import (ScanTemplateError, build_command, list_templates, nmap_available)

# --------------------------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------------------------

def _first(d, *keys, default=None):
    """Return the first present, non-None value among several possible keys."""
    if not isinstance(d, dict):
        return default
    for k in keys:
        if d.get(k) is not None:
            return d[k]
    return default

def _check_target_shape(target):
    """
    Defence in depth, independent of Allowlist: the target comes from an
    LLM so this makes sure that it is plain text and that cannot be read
    by nmap as an option (eg: "-iL etc/passwd") before it goes anywhere
    Returns a problem description or None if target looks fine.
    """
    if not isinstance(target, str) or not target.strip():
        return "I couldn't work out which target to scan. Please name an IP or hostname."
    if target != target.strip() or any(c.isspace() for c in target):
        return "the target contains whitespace, which is not allowed."
    if target.startswith("-"):
        return "the target looks like a command-line option, not a host"
    return None

def format_summary(parsed, result):
    """Plain text summary of parsed scan"""
    lines = []
    hosts = parsed.get("hosts") or []

    if not hosts:
        lines.append("No hosts were reported in the scan output.")

    for host in hosts:
        ip = _first(host, 'ip', 'ip_address', 'address', default='unknown')
        name = _first(host, 'hostname', 'name')
        status = _first(host, 'status', 'state', default='unknown')
        latency = _first(host, 'latency', 'latency_seconds')

        title = f"Host {ip}" + (f" ({name})" if name else "")
        detail = f"status: {status}"
        if latency is not None:
            detail += f", latency: {latency}s"
        lines.append(f"{title} - {detail}")

        not_shown = host.get('not_shown') if isinstance(host, dict) else None
        if isinstance(not_shown, dict):
            lines.append(
                f" Not shown: {not_shown.get('count')} "
                f"{not_shown.get('state')} {not_shown.get('protocol')} ports"
            )

        for p in (host.get('ports') or []) if isinstance(host, dict) else []:
            port = _first(p, "port", "portid", "number", default='?')
            proto = _first(p, 'protocol', "proto", default='tcp')
            state = _first(p, 'state', default='?')
            service = _first(p, "service", "name")
            version = _first(p, 'version')
            row = f" {port}/{proto} {state}"
            if service:
                row += f" {service}"
            if version:
                row += f" ({version})"
            lines.append(row)
    open_ports = get_open_ports(parsed)
    lines.append(f"Open ports found: {len(open_ports)}")

    summary = parsed.get("summary")
    if isinstance(summary, dict):
        lines.append(
            f"Nmap reports {summary.get('hosts_up')} of "
            f"{summary.get('hosts_scanned')} host(s) up, "
            f"Scan time {summary.get("scan_time_seconds")}s."
        )
    if not result.get("success"):
        lines.append(f"Note: nmap returned with code {result.get('returncode')}.")
        stderr = (result.get('stderr') or "").strip()
        if stderr:
            lines.append(f"nmap said: {stderr}")
    return "\n".join(lines)



# --------------------------------------------------------------------------------------------------------
# core request handler (Only for testing)
# --------------------------------------------------------------------------------------------------------

def handle_request(request, provider, allowlist, use_llm_summary=False, confirm=None):
    """ Run one natural-language request through the whole pipeline and return the text to show the user.
        Never raises for expected failures.
        confirm: optional callable(command list) -> bool. If it returns
                the scan is not run
    """
    target = None
    try:
        intent = parse_intent(request, provider)
        target = intent.get("target")
        scan_type = intent.get("scan_type")
        port_spec = intent.get("port_spec")

        problem = _check_target_shape(target)
        if problem:
            return f"Refused: {problem}"
        if not scan_type:
            return "Error: I couldn't work out which type of scan you want."

        allowlist.validate(target)
        built = build_command(scan_type, target, port_spec)

        command = built["command"]

        if built['downgraded']:
            print(f"Note: {scan_type} requires Admin rights,"
                  "so a TCp connect scan (-sT) will be performed instead")
        if confirm is not None and not confirm(command):
            return "Cancelled. Nothing was run."
        result = run_scan(command)

    except LLMError as e:
        return f"Error (language model): {e}"
    except TargetNotAllowedError as e:
        reason = getattr(e, "reason", None) or str(e)
        return f"Refused: target '{target}' is not on the allowlist. {reason}"
    except ScanTemplateError as e:
        return f"Error (scan options): {e}"
    except ExecutionError as e:
        return f"Error (running nmap): {e}"
    
    stdout = result.get("stdout") or ""
    if not result.get("success") and not stdout.strip():
        stderr = (result.get("stderr") or "").strip() or "no error text"
        return f"Scan failed with (exit code {result.get(f'returncode')}): {stderr}"

    parsed = parse_nmap_output(stdout)
    header = (
        f"Ran: {' '.join(result.get('command', command))} "
        f"({result.get('duration_seconds')}s)"
    )

    if use_llm_summary:
        try:
            body = summarize_results(parsed, provider)
        except LLMError as e:
            body = (
                f"(LLM summary failed: {e})\n" + format_summary(parsed, result)
            )
    else:
        body = format_summary(parsed, result)

    return f"{header}\n\n{body}"


# -------------------------------------------------------------------------------------------------------
# Interactive Front-end
# -------------------------------------------------------------------------------------------------------

def _ask_confirm(command):
    answer = input(f"About to run : {' '.join(command)}\n Proceed? [y/N]")
    return answer.strip().lower() in ("y", "yes")

def _print_help():
    print("Type a request such as: run a quick scan on 192.168.1.10")
    print("Commands: help, allowlist, quit")
    try:
        templates = list_templates()
        print("Scan types:")
        for name, desc in templates.items():
            print(f" {name}: {desc}")
    except Exception as e:
        print(f"(could not list scan types: {e})")


def main():
    ap = argparse.ArgumentParser(description="Natural-language nmap agent")
    ap.add_argument("request", nargs="*", help="one-shot request(omit for chat loop)")
    ap.add_argument("--model", default="llama3.1", help="Ollama model name")
    ap.add_argument("--host", default="http://localhost:11434", help="Ollama URL")
    ap.add_argument("--llm-summary", action="store_true", help="use the llm to write to summary")
    ap.add_argument("--yes", action="store_true", help="Don not ask for confirmation before running a scan")
    args = ap.parse_args()

    if not nmap_available():
        print("nmap was not found on PATH. Install it from https://nmap.org/download.html")
        return 1

    try:
        allowlist = Allowlist()
    except AllowlistError as e:
        print(f"Could not load the allowlist: {e}")
        print("Run from the project root so config/allowlist.yaml can be found")
        return 1

    provider = OllamaProvider(model=args.model, host=args.host)
    confirm = None if args.yes else _ask_confirm

    if args.request:
        print(handle_request(" ".join(args.request), provider, allowlist,
                         args.llm_summary, confirm))
        return 0
    print("nmap_agent. Type 'help' for examples, 'quit/exit' to exit")
    while True:
        try:
            line = input("\nscan> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        low = line.lower()
        if low == "help":
            _print_help()
            continue
        if low in ("quit", "exit"):
            break
        if low == "allowlist":
            for entry in allowlist.list_entries():
                print(f" {entry}")
            continue
        print(handle_request(line, provider, allowlist, args.llm_summary, confirm))
    return 0


if __name__ == "__main__":
    sys.exit(main())