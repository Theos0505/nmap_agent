# nmap_agent

A command-line tool that turns plain-English scan requests into safe, allowlisted
[nmap](https://nmap.org) scans, using a local LLM through [Ollama](https://ollama.com).

```
scan> run a quick scan on 127.0.0.1
About to run : nmap -sT -F -T3 127.0.0.1
 Proceed? [y/N] y
Ran: nmap -sT -F -T3 127.0.0.1 (2.97s)

Host 127.0.0.1 (localhost) - status: up, latency: 0.00048s
 Not shown: 98 closed tcp ports
 135/tcp open msrpc
 445/tcp open microsoft-ds
Open ports found: 2
Nmap reports 1 of 1 host(s) up, Scan time 1.02s.
```

> **Only scan systems you own or have written permission to test.**
> Unauthorised scanning may be illegal where you live.

## How it works

```
your request
  -> LLM reads it and proposes {scan_type, target, port_spec}   (output treated as untrusted)
  -> target shape check      (rejects empty, spaced, or "-"-prefixed targets)
  -> allowlist check         (target must be in config/allowlist.yaml)
  -> build_command           (fixed scan templates, no free-form flags)
  -> you confirm the exact command  [y/N]
  -> nmap runs               (argument list, shell=False)
  -> output is parsed and summarised in plain Python
```

The LLM never builds the nmap command itself. It can only pick one of the
predefined scan types and propose a target, and every proposal goes through the
checks above before anything runs.

## Safety design

- **LLM output is untrusted.** It only proposes a scan; code decides what runs.
- **Allowlist, fail-closed.** Targets not in the allowlist are refused.
- **Target shape check.** Blocks option-like input such as `-iL targets.txt`.
- **Fixed templates.** Scan flags come from code, not from the model.
- **No shell.** Commands run as argument lists with `shell=False`, and the
  executor refuses any command that does not start with `nmap`.
- **Human confirmation.** You see the exact command before it runs
  (`--yes` skips this; use with care).
- **Scan results stay local.** The default summary is plain Python; results
  are only sent to the LLM if you ask for `--llm-summary`.

## Requirements

- Windows with PowerShell (developed and tested on Windows)
- Python 3
- [nmap](https://nmap.org/download) on your `PATH`
- [Ollama](https://ollama.com) with the `llama3.1` model

## Setup

```powershell
git clone <your-repo-url>
cd nmap_agent

# Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Install Python dependencies
python -m pip install -r requirements.txt

# Get the model (Ollama must be installed and running)
ollama pull llama3.1
```

If PowerShell blocks `Activate.ps1`, allow scripts for the current window only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Check everything is in place:

```powershell
nmap --version
ollama list
```

## Configure the allowlist

Edit `config/allowlist.yaml`. Only targets listed here can be scanned.
Single IPs, CIDR ranges and hostnames are supported.

```yaml
allowed_targets:
  - 127.0.0.1
  - 192.168.1.0/24
```

## Usage

Run from the project folder with the virtual environment active.

**One-shot**

```powershell
python cli.py "run a quick scan on 127.0.0.1"
```

**Interactive chat**

```powershell
python cli.py
```

| Chat command | What it does |
|---|---|
| `help` | Show example requests and scan types |
| `allowlist` | Show the allowed targets |
| `quit` / `exit` | Leave the chat |

**Options**

| Option | What it does |
|---|---|
| `--llm-summary` | Ask the LLM to write the summary (falls back to the plain summary if it fails) |
| `--yes` | Skip the confirmation prompt |

## Scan types

| Scan type | Description |
|---|---|
| `ping_scan` | Check which hosts are online (no port scan) |
| `quick_scan` | Fast scan of the 100 most common ports |
| `connect_scan` | Standard TCP connect scan |
| `syn_scan` | TCP SYN scan (stealthier, faster; needs administrator rights) |
| `version_scan` | Detect the service and version running on open ports |
| `full_port_scan` | Scan all 65535 TCP ports |

`syn_scan` needs administrator rights. Without them, the tool falls back to a
TCP connect scan and tells you before you confirm.

## Project structure

```
nmap_agent/
  cli.py                 # one-shot and chat interface
  config/allowlist.yaml  # targets you are allowed to scan
  core/
    llm_interface.py     # Ollama provider, intent parsing, optional LLM summary
    scan_templates.py    # fixed scan types -> nmap argument lists
    allowlist.py         # target validation against the allowlist
    executor.py          # runs nmap safely (no shell, nmap only)
    parser.py            # turns nmap text output into structured data
```

## Known limitations

- **One scan per request.** "Do a connect scan and a ping scan" runs only one of them.
- **The LLM can misread requests**, including proposing a target you did not
  type. The allowlist and the confirmation prompt are there for this reason:
  always read the command before answering `y`.
- **Results vary between runs.** Ports open and close as services start and stop.
- Tested with `llama3.1` on Windows only.

## License

TODO: choose a license (for example MIT).
