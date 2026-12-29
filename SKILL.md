---
name: tao-host-security-audit
description: Read-only forensic security inspection and malware hunt across macOS and Linux hosts (local or remote over SSH). Use when the user asks to 主机安全巡检, 每周巡检, 恶意软件排查, 排查木马/后门/挖矿/窃密, check if a machine is compromised, hunt for persistence, backdoors, privilege escalation, credential stealers, cryptominers, RATs, suspicious LaunchAgents/LaunchDaemons/systemd units/cron, SSH backdoors, malicious npm/python/shell scripts, data exfiltration, or to audit installed Claude skills and MCP servers for malicious code. Also use for the weekly recurring fleet scan and for comparing a host against a stored baseline.
---

# Host Security Audit (macOS + Linux)

Forensic triage to find **abnormal behavior and attack chains** — not filename matching.

## 第一原则：只读 / Forensic Read-Only Mode

**Default to read-only. Before hard evidence exists, NEVER:**

- 删除文件 · kill 进程 · 修改启动项 · 修改防火墙 · 卸载软件
- 修改 cron / systemd / LaunchAgent · 修改 shell 配置
- 上传本机文件到第三方（含在线沙箱 — 路径和用户名本身即敏感信息）
- **执行任何发现的可疑脚本或二进制文件**

If HIGH/CRITICAL is found, **report evidence and recommendations only**. Any delete /
quarantine / kill / disable action requires the user's explicit approval first. Recommend via
a copy-pasteable command block; let the user run it.

**This binds the unattended weekly run too.** A scheduled run has no one to approve anything,
so it may only observe and report. It must never remediate, no matter how obvious the fix.

**Never output secret material.** Report *access behavior and file paths* only — never private
keys, seeds, passwords, cookie values, or token contents. Redact env var values; print key
names only. Key **fingerprints** are fine and are the main attribution tool.

**Evidence discipline:**
- 不要仅凭进程名称判断恶意 — verify by signature, path, parent, open handles.
- 不要只按端口判断 — identify the owning process first.
- 命令历史只是线索，不是最终证据 — corroborate with filesystem/process evidence.
- **Validate a probe before trusting its output.** Run a control: search for something you
  know is there. If the known-good item doesn't come back, the method is wrong, not the host
  clean. This has caught more wrong conclusions in this skill's history than anything else.

## 主机清单

`hosts.conf` (copy from `hosts.conf.example`) — `name|ssh_target|os|notes`, one line per host.
`ssh_target` of `local` runs without ssh. `name` keys the baseline files, so keep it stable.
Supports any mix of macOS and Linux hosts. Read the `notes`: they record which accounts and
services are *authorized*, which is what keeps a known-good third party from being re-reported
as an intruder every week.

## Scope: local or remote

- **Local:** run commands directly.
- **Remote:** `ssh -o BatchMode=yes -o ConnectTimeout=15 <host> 'bash -s' <<'EOF' … EOF`.
  `timeout(1)` does not exist on stock macOS — rely on SSH's own `ConnectTimeout`.
- **Remote macOS cannot see TCC-protected data or GUI state** — say so in the report.
- **`sudo` over ssh:** non-interactive ssh has no TTY, so an interactive `sudo` fails with
  "a terminal is required". Test `sudo -n true` first. If passwordless sudo is unavailable,
  switch to unprivileged methods **and state the resulting visibility limit** — do not let a
  silently-degraded probe read as a clean result. A command the user must run themselves needs
  `ssh -t`.

## Method (15 steps)

Run in order. Batch related commands per round trip.
Cookbooks: `references/commands.md` (macOS) · `references/commands-linux.md` (Linux).

1. **System identity** — `uname -a`, `sw_vers` / `/etc/os-release`, uptime, hostname, `id`.
2. **Accounts & sessions** — macOS `dscl . -list /Users UniqueID`; Linux `/etc/passwd` uid≥1000
   plus `getent group sudo wheel admin` and `/etc/sudoers.d`. `who -a`, `last`. Flag any
   account or login source you cannot attribute.
3. **Processes** — full `ps`; root processes running from user-writable paths; processes from
   `/tmp`, `~/Downloads`, dot-dirs. Attribute *every* unfamiliar name before moving on.
   Walk the parent chain to the top — a scary-looking process is often a known agent's child.
4. **Network** — listeners (`*`/`0.0.0.0` = all interfaces vs loopback = local-only),
   established connections, owning PIDs. **Docker bypasses ufw**: published ports are DNAT'd
   PREROUTING → FORWARD → DOCKER and never traverse ufw's INPUT, so a "closed" firewall does
   not mean a closed port. Cross-check reachability from a second host.
5. **Persistence** — macOS: LaunchAgents/LaunchDaemons (user + `/Library` + system),
   `PrivilegedHelperTools`, login items (BTM). Linux: `/etc/systemd/system`, enabled units,
   **per-user systemd units for every user**, cron spool, `/etc/cron.d`, `/etc/ld.so.preload`.
6. **SSH backdoor** — `authorized_keys` for every user (**absence is strong negative
   evidence**), `sshd -T` effective config: `PermitRootLogin`, `PasswordAuthentication`,
   `ForceCommand`, `AuthorizedKeysCommand`, `PermitTunnel`. Verify each key's fingerprint
   against one you can attribute. sshd logs the fingerprint on `Accepted publickey` lines —
   build a per-key usage table (count / first / last / source IPs) to separate live keys from
   dormant ones. That table is the attribution oracle.
7. **Privilege escalation** — setuid/setgid outside standard bin dirs; **root daemons whose
   program lives in a user-writable path**; world-writable files in persistence dirs.
   **This is where real findings usually are** — the one live HIGH in this skill's history was
   exactly this (a root LaunchDaemon pointing at an unsigned user-writable binary).
8. **High-risk dirs** — executables in `/tmp`, `/var/tmp`, `/dev/shm`, `~/Downloads`. Check the
   execute bit: a non-executable script cannot run.
9. **Malicious scripts** — npm lifecycle hooks (`preinstall`/`install`/`postinstall`/`prepare`),
   obfuscated JS/Python, dropper patterns, `curl|bash`.
10. **Browser & wallet** — extension inventory, non-canonical registrations, wallet extensions,
    local CDP / remote-debugging ports (`9222` or Electron/V8 inspector ports: check HTTP
    `/json/version` metadata to separate Chrome 144+ UI-gated debugging returning `404` from
    unauthenticated endpoints returning `webSocketDebuggerUrl` that allow silent same-UID takeover).
11. **Credential access** — open handles (`lsof`) on cookie stores, `~/.ssh/id_*`, keychain,
    cloud creds. **The decisive stealer test is cross-application access.**
12. **Shell history & profiles** — `curl|bash`, `base64 -d`, `chmod +s`, `csrutil disable`,
    `spctl --master-disable`, `/dev/tcp/`; verify shell profiles are unmodified.
13. **Timeline** — files modified in persistence dirs and home dotfiles over 7d/30d; macOS
    quarantine DB for download provenance.
14. **Skills & MCP audit** — see below.
15. **Attack chains** — assemble findings into 初始访问 → 落地 → 持久化 → 提权 → 外传.
    Say plainly when no chain exists.

### Step 14 — Agent supply chain (skills & MCP)

Agent tooling executes code and reads your data, so it is part of the host's attack surface.

- **Skills:** enumerate `~/.claude/skills/` and plugin skills. **Resolve symlinks** (`find -L`,
  `readlink -f`) — a skill symlinked outside the skills dir is worth following. Check scripts'
  imports for network (`requests`, `urllib`, `socket`, `http`) and shell-exec (`subprocess`,
  `os.system`, `eval`, `exec`) primitives. Pure-stdlib, no-network scripts are low risk.
- **MCP:** parse every config — `~/.claude.json`, `~/.claude/settings.json`,
  `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.cursor/mcp.json`,
  `~/.kiro/settings/mcp.json`, `~/.workbuddy/**/mcp.json`, and **project `.mcp.json` files**.
  Recurse: `mcpServers` blocks appear nested under project scopes, not only at the root.
- Record **command + args** or remote URL, and **env key names with values redacted**.
- Flag: inline `python -c` / `node -e` shims (read them in full), `npx` packages whose scope is
  not the vendor's official one, alternate registries (`--registry=…`), `curl|bash` installers,
  and remote endpoints you cannot attribute.
- **Distinguish catalog from active.** A marketplace of hundreds of connectors is a latent
  surface; only those present in a config are live. Report both counts, never conflate them.
- Check `settings.json` for `hooks` — hooks auto-execute.

## Risk levels

- **LOW** — normal, or a config choice with no realistic path to harm.
- **MEDIUM** — real exposure, conditional on another event (untrusted network, poisoned
  dependency). Not evidence of compromise.
- **HIGH** — a ready-to-use privilege-escalation or unauthorized-access path, or unexplained
  privileged activity. Still not proof of intrusion.
- **CRITICAL** — active malicious code, confirmed unauthorized access, or credential theft in
  progress.

Rate the **exposure**, then state the **intrusion verdict separately**. A machine can be HIGH
risk with zero evidence of compromise — say so explicitly rather than letting the level imply
a breach.

## Weekly routine

`scripts/weekly-scan.sh` snapshots every host in `hosts.conf`, installs the new baseline, and
prints the **delta**. `--dry-run` diffs without installing. Exit 0 = all hosts snapshotted;
exit 1 = at least one host failed.

The value of a recurring scan is the delta, not re-reading the same output:

1. Run the collector. **Read the failure block first.** An unreachable host is a blind spot,
   not a clean host — never fold it into a pass. A snapshot that fails validation is rejected
   rather than installed, so a truncated file can't become next week's reference and swallow
   real changes.
2. For every delta line, attribute it to a cause before judging it. Lead the report with what
   changed: new daemons/units, new listeners, new authorized_keys, new setuid files, new
   MCP servers/skills, a `probe:` line that lost `sudo-n=yes` (visibility dropped — investigate
   before trusting the rest of that host's sections).
3. Unchanged hosts get one line, not a re-litigated section.
4. Only escalate to the full 15-step method on a host whose delta warrants it, or when the user
   asks for a deep scan.

`baselines/.corrupt/` holds snapshots rejected as unreliable; they are kept, not deleted.

## Report format

Use `references/report-template.md`. Required sections, in order:

`## Security Verdict` (Risk Level + Status: NO CONFIRMED MALWARE / SUSPICIOUS ACTIVITY FOUND /
LIKELY COMPROMISED / ACTIVE COMPROMISE) · `## Running Processes` · `## Network Connections`
(PID / process / remote IP-domain / port) · `## Persistence` · `## Suspicious Files` (path,
type, hash, created+modified time, why suspicious, associated process) · `## Browser / Wallet
Risks` · `## Credential Access` · `## Skills & MCP` · `## Attack Chains` ·
`## Recommended Actions` (ordered: 1 immediate, 2 processes to isolate, 3 files for further
analysis, 4 credentials to rotate, 5 whether to reinstall the OS).

**Always end by answering:** 目前是否有足够证据说明这台机器已经被入侵？ — with exactly one of
**没有发现 / 可疑 / 高度怀疑 / 确认入侵**.

State visibility limits honestly (fake-IP proxying, TCC-blocked queries, no passwordless sudo,
server-side tunnel configs, unreadable BTM). An unstated gap is worse than a known one.

## Avoiding false positives

**Read `references/false-positives.md` before reporting any finding.** Every trap in it
produced a wrong conclusion in a real run. The most common:

- `ps | grep <pattern>` **matches your own scan process.** Re-check hits with full command lines.
- `lsof -p PID -i` **ORs** its filters. Use `lsof -a -p PID -i` to AND them.
- `lsof -iTCP -sTCP:LISTEN` as non-root hides **all root listeners**; `ss` without privilege
  drops the `users:(())` process field entirely.
- `grep -L` lists files **without** matches — the inverse of `-l`.
- `cmd | sed … || echo fallback` — the fallback never fires; `sed` exits 0. Several checks
  silently returned nothing this way.
- `PPID=…` is a **readonly** bash variable; the assignment fails silently.
- Chrome extension `location=5` is a **built-in component**, `10` is external; only **`4`** is
  unpacked/dev-mode.
- An unsigned or `codesign -v`-failing binary is not automatically malicious — check whether it
  is *writable* and whether the failure is only a resource-manifest mismatch.
- Verify integrity before calling something tampered: `codesign --verify --deep --strict`, and
  cross-reference the hash against the same file on another host when available.
