# tao-host-security-audit

Read-only forensic security inspection and malware hunt skill for **macOS** and **Linux** hosts (local or remote over SSH).

Designed for AI coding agents (Claude Code, Codex, etc.) and recurring weekly fleet checks with baseline diffing.

## Features

- **Strictly read-only (Forensic Read-Only Mode):** never deletes files, kills processes, modifies startup items/firewalls, or executes suspicious scripts.
- **15-step inspection method:** identity, accounts, processes, network, persistence, SSH backdoors, privilege escalation, high-risk dirs, scripts, browser/wallet risks, credential access, history/profiles, timeline, agent supply chain (skills & MCP), and attack chain reconstruction.
- **Agent supply chain audit:** includes `scripts/mcp_audit.py` to enumerate MCP configs across agent clients (recursive `mcpServers`, env values redacted).
- **Weekly baseline diffing:** `scripts/baseline.sh` and `scripts/weekly-scan.sh` snapshot hosts to `baselines/<name>-<YYYY-MM-DD>.txt` and report only validated deltas.
- **Real-world false-positive traps:** documented in `references/false-positives.md`.

## Layout

```text
.
├── SKILL.md                  # Main skill instructions and 15-step workflow
├── hosts.conf.example        # Host inventory template (copy to hosts.conf)
├── baselines/
│   └── README.md             # Baseline snapshot notes (snapshots are gitignored)
├── references/
│   ├── commands.md           # macOS read-only command cookbook
│   ├── commands-linux.md     # Linux read-only command cookbook
│   ├── false-positives.md    # Common tooling & OS false-positive traps
│   └── report-template.md    # Required audit report structure
└── scripts/
    ├── baseline.sh           # Single-host read-only snapshot collector (stdout only)
    ├── mcp_audit.py          # MCP config enumerator (redacts env values)
    └── weekly-scan.sh        # Multi-host snapshot & diff runner
```

## Quick Start

1. Link or copy this directory into your agent's skills folder:

   ```bash
   ln -s /path/to/tao-host-security-audit ~/.claude/skills/tao-host-security-audit
   ```

2. Create your local host inventory:

   ```bash
   cp hosts.conf.example hosts.conf
   # Edit hosts.conf with your own hosts and authorized-service notes
   ```

3. Run a baseline snapshot (dry run first):

   ```bash
   bash scripts/weekly-scan.sh --dry-run
   bash scripts/weekly-scan.sh
   ```

> **Note:** `hosts.conf`, `baselines/*.txt`, and `baselines/.corrupt/` are ignored by `.gitignore` so local host inventories and snapshots are never committed.

## Security Notice

- Never commit real `hosts.conf` entries, baseline snapshots, IP addresses, or credentials.
- If a finding requires remediation, the skill outputs recommendations and copy-pasteable commands for human approval rather than executing them.
