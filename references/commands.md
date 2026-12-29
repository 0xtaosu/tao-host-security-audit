# Command Cookbook (macOS)

All commands here are **read-only**. Nothing in this file modifies the host.
Remote form: wrap a block in `ssh -o BatchMode=yes -o ConnectTimeout=10 <host> 'bash -s' <<'EOF' ... EOF`.
`timeout(1)` does not exist on stock macOS — do not use it.

## 1. System identity

```bash
sw_vers; uname -a; hostname; uptime; id; sysctl -n kern.boottime
csrutil status                      # SIP
spctl --status                      # Gatekeeper
fdesetup status                     # FileVault
/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode --listapps
# Run OUTSIDE Seatbelt/agent sandboxes (sandboxed socketfilterfw falsely reports State = 0).
# In --listapps, flag generic interpreters (node, python3, ruby) set to "Allow incoming connections".
```

## 2. Accounts & sessions

```bash
dscl . -list /Users UniqueID | awk '$2>=500'
dscl . -read /Groups/admin GroupMembership
who -a; last -20
ls -la /var/root 2>/dev/null        # root home activity
```

## 3. Processes

```bash
ps -axo user,pid,ppid,%cpu,%mem,lstart,command
# root processes whose binary lives somewhere a user can write:
ps -axo user,pid,command | awk '$1=="root"' | grep -E '/Users/|/tmp/|/var/tmp/|/Volumes/'
# processes launched from dot-directories or Downloads:
ps -axo pid,command | grep -E '/\.[A-Za-z0-9_-]+/|Downloads/' | grep -v grep
```

Miner check — **split the pattern so the grep does not match itself**:

```bash
ps -axo pid,command | grep -Ei 'xmri[g]|mine[r]d|stratum\+tc[p]|cpuminer|ethminer|nicehash'
```

High-CPU attribution (a miner pins a core; an idle "miner-named" process is usually not one):

```bash
ps -axo pid,%cpu,command -r | head -15
```

## 4. Network

```bash
lsof -nP -iTCP -sTCP:LISTEN                     # listeners; note *: vs 127.0.0.1
lsof -nP -iTCP -sTCP:ESTABLISHED
lsof -nP -iUDP
netstat -anv -p tcp | head -50
# what a single PID has open (-a ANDs the filters; without it lsof ORs them):
lsof -nP -a -p <PID> -i
lsof -nP -a -p <PID>                            # files too
```

Interpretation:
- `*:PORT` = reachable from the LAN. `127.0.0.1:PORT` / `[::1]:PORT` = local only.
- Under a fake-IP proxy (Clash: `198.18.0.0/16`), remote addresses are **synthetic** — they do not reveal the true destination. Read the proxy's own log/config instead, and say so in the report.

## 5. Persistence

```bash
ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons 2>/dev/null
ls -la /System/Library/LaunchAgents /System/Library/LaunchDaemons | head
ls -la /Library/PrivilegedHelperTools 2>/dev/null

for f in ~/Library/LaunchAgents/*.plist /Library/LaunchAgents/*.plist /Library/LaunchDaemons/*.plist; do
  [ -f "$f" ] || continue
  echo "=== $f"; plutil -p "$f" | grep -E 'Label|Program|ProgramArguments|RunAtLoad|KeepAlive|StartInterval|WatchPaths|^ *"[0-9]'
done

launchctl list | head -60
sudo launchctl print-disabled system 2>/dev/null

crontab -l 2>/dev/null; sudo crontab -l 2>/dev/null
ls -la /etc/periodic/*/ /etc/cron.d 2>/dev/null
sfltool dumpbtm 2>/dev/null | head -80        # login items; often needs Full Disk Access
```

Triage each plist by: **who owns it**, **what `Program` points at**, **whether that path still exists**, and **whether the app that installed it is still installed**. An orphan daemon pointing at a user-writable binary is the classic finding.

`RunAtLoad=false` + `KeepAlive=false` + not in `launchctl list` = inert (documented clutter, not a live risk).
`KeepAlive=true` = killing the PID accomplishes nothing; it respawns.

## 6. SSH

```bash
ls -la ~/.ssh
cat ~/.ssh/authorized_keys 2>/dev/null || echo "NO authorized_keys"     # absence = strong negative evidence
ssh-keygen -lf ~/.ssh/authorized_keys 2>/dev/null                       # fingerprints
for k in ~/.ssh/*.pub; do ssh-keygen -lf "$k"; done                     # compare fingerprints to attribute each key
grep -Ev '^\s*#|^\s*$' /etc/ssh/sshd_config; ls /etc/ssh/sshd_config.d/ 2>/dev/null
grep -Ei 'ForceCommand|AuthorizedKeysCommand|PermitRootLogin|PermitTunnel|AllowTcpForwarding|GatewayPorts' /etc/ssh/sshd_config
systemsetup -getremotelogin 2>/dev/null
```

## 7. Privilege escalation

A full-depth `find /Users` takes minutes and will blow a 120 s tool timeout — run it as a
**background task** and collect it later, or bound it with `-maxdepth 6` for a quick pass.

```bash
find /Users /tmp /var/tmp /Library/PrivilegedHelperTools -xdev \( -perm -4000 -o -perm -2000 \) -type f -ls 2>/dev/null
find /Library/LaunchDaemons /Library/LaunchAgents -type f -perm -o+w -ls 2>/dev/null
grep -l -E '/Users/|/tmp/|Downloads' /Library/LaunchDaemons/*.plist 2>/dev/null   # root daemon -> user-writable program
```

For each hit, record the full triple that makes it exploitable:

```bash
stat -f 'mode=%Sp owner=%Su:%Sg size=%z birth=%SB mod=%Sm' <file>
ls -ld "$(dirname <file>)"        # unlink/replace needs write on the DIRECTORY, not the file
shasum -a 256 <file>; file <file>
codesign -dv --verbose=2 <file> 2>&1 | head
codesign --verify --deep --strict <file> 2>&1     # integrity, separate from trust
```

setuid-root **and** world-writable **and** in a world-writable directory = anyone can replace it and get root. That is HIGH/CRITICAL regardless of who shipped it.

## 8. High-risk directories

```bash
ls -la /tmp /private/tmp /var/tmp ~/Downloads 2>/dev/null | head -60
find /tmp /private/tmp /var/tmp -xdev -type f -perm -u+x -ls 2>/dev/null | head -40
find ~/Downloads -type f \( -name '*.sh' -o -name '*.command' -o -name '*.pkg' -o -name '*.dmg' \) -mtime -30 -ls 2>/dev/null
```

A `.sh` without the execute bit still runs under `sh file` — note the bit, don't over-weight it.

## 9. Scripts & packages

```bash
# npm lifecycle hooks in installed dependencies
find ~ -maxdepth 6 -name package.json -path '*/node_modules/*' -newermt '-30 days' 2>/dev/null | head
grep -l -E '"(pre|post)?install"|"prepare"' <those files>
# obfuscation / dropper patterns
grep -rIl -E 'eval\(|Function\(|atob\(|base64 -d|child_process|\bexec\(' ~/.npm ~/.config 2>/dev/null | head
```

Never run a suspicious script to "see what it does".

## 10. Browser & wallet

```bash
ls ~/Library/Application\ Support/Google/Chrome/*/Extensions 2>/dev/null
python3 - <<'PY'
import json,os,glob
for sp in glob.glob(os.path.expanduser('~/Library/Application Support/Google/Chrome/*/Secure Preferences')):
    d=json.load(open(sp))
    for eid,v in d.get('extensions',{}).get('settings',{}).items():
        loc=v.get('location'); name=(v.get('manifest') or {}).get('name','?')
        if loc==4: print('DEV-MODE(unpacked):',eid,name,sp)
PY
lsof -nP -iTCP:9222 -sTCP:LISTEN      # also check any other 127.0.0.1:92xx Electron/Node inspector ports
# Distinguish Chrome 144+ UI-gated debugging (HTTP 404 on /json/version) from unauthenticated CDP
# (HTTP 200 with webSocketDebuggerUrl). Metadata probe only — NEVER connect to the WebSocket:
curl -is --max-time 2 http://127.0.0.1:9222/json/version | head -20
ls ~/Library/Application\ Support/*/Local\ Extension\ Settings 2>/dev/null
```

Only `location=4` (unpacked / developer mode) is a real signal. `1`=webstore, `5`=component bundled in Chrome.app, `10`=external.

## 11. Credential access — the decisive test

```bash
# Who currently holds cookie stores / keys / keychains open?
lsof -nP 2>/dev/null | grep -Ei 'Cookies|login\.keychain|/\.ssh/id_|\.aws/credentials|\.config/gcloud|wallet|keystore' \
  | awk '{print $1,$2,$NF}' | sort -u
```

Read the **process column**, not the file column: Chrome holding Chrome's cookies is normal. **Cross-application** access — an unrelated binary with Chrome's `Cookies`, `~/.ssh/id_ed25519`, and `login.keychain` open at once — is the stealer signature. No cross-app handles = strong evidence of no active stealer.

Report paths and behavior only. **Never print key/cookie/seed contents.**

```bash
ls -la ~/.ssh ~/.aws ~/.config/gcloud 2>/dev/null      # existence and perms only
find ~ -maxdepth 4 -name '.env' -not -path '*/node_modules/*' 2>/dev/null | wc -l   # count, do not cat
```

## 12. History & shell profiles

```bash
grep -nE 'curl [^|]*\| *(ba)?sh|wget [^|]*\| *(ba)?sh|base64 -d|chmod \+s|csrutil disable|spctl --master-disable|/dev/tcp/|nc -l' \
  ~/.zsh_history ~/.bash_history 2>/dev/null | tail -40
for f in ~/.zshrc ~/.zprofile ~/.bashrc ~/.bash_profile ~/.profile /etc/zshrc /etc/profile; do
  [ -f "$f" ] && { echo "=== $f"; stat -f '%Sm %z' "$f"; tail -20 "$f"; }
done
```

History is a **lead**, not proof. A `curl|bash` line means look for what it installed — find the artifact before calling it a finding.

## 13. Timeline & provenance

```bash
find ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons -mtime -7 -ls 2>/dev/null
find ~ -maxdepth 2 -name '.*' -mtime -7 -ls 2>/dev/null | head -40
# download provenance
sqlite3 ~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 \
  "select datetime(LSQuarantineTimeStamp+978307200,'unixepoch','localtime'),LSQuarantineAgentName,LSQuarantineDataURLString from LSQuarantineEvent order by 1 desc limit 25;" 2>/dev/null
xattr -p com.apple.quarantine <file> 2>/dev/null
```

## 14. Skills & MCP

```bash
ls -la ~/.claude/skills/ ~/.claude/plugins 2>/dev/null
find -L ~/.claude/skills -maxdepth 2 -name SKILL.md 2>/dev/null
for d in ~/.claude/skills/*; do [ -L "$d" ] && echo "SYMLINK $d -> $(readlink -f "$d")"; done
find -L ~/.claude/skills -type f \( -name '*.py' -o -name '*.sh' -o -name '*.js' \) 2>/dev/null
grep -rn -E '^\s*(import|from)\s+(requests|urllib|socket|http|subprocess|os)\b|os\.system|eval\(|exec\(' \
  $(find -L ~/.claude/skills -type f -name '*.py' 2>/dev/null) 2>/dev/null
python3 -c "import json,os;d=json.load(open(os.path.expanduser('~/.claude/settings.json')));print(list(d));print('HOOKS:', 'hooks' in d)"
```

Ready-made MCP enumerator (recurses nested `mcpServers`, redacts env values, prints key names only):

```bash
python3 ~/.claude/skills/tao-host-security-audit/scripts/mcp_audit.py
```

Configs it covers — extend the list if the user has other agent clients:

```
~/.claude.json
~/.claude/settings.json
~/Library/Application Support/Claude/claude_desktop_config.json
~/.cursor/mcp.json
~/.kiro/settings/mcp.json
~/.workbuddy/mcp.json  and  ~/.workbuddy/connectors/*/mcp.json
<project>/.mcp.json
```

```bash
grep -rn -E 'curl -[a-zA-Z]*s[a-zA-Z]* [^|]*\| *(ba)?sh|--registry=|npx +-y +[^ ]*' \
  ~/.workbuddy/connectors-marketplace/connectors 2>/dev/null | head -30
```

Cross-reference every flagged connector against the **configured** set. A hit in an unconfigured marketplace entry is latent, not live — and a `curl|bash` inside a documentation block is not executable code.

## Baseline snapshot (for weekly diffing)

Use `scripts/baseline.sh`. It writes **only to stdout** — the caller owns the redirect.
Never re-inline this as a `{ … } > "$B"` block: two overlapping runs sharing one fd
interleave and silently corrupt the file (seen 2026-09-12: sections duplicated,
a listener line cut mid-word into the next header).

```bash
cd ~/.claude/skills/tao-host-security-audit
D=$(date +%F)
# local
bash scripts/baseline.sh > baselines/$(hostname -s)-$D.txt
# remote
ssh -o BatchMode=yes -o ConnectTimeout=15 <host> 'bash -s' < scripts/baseline.sh > baselines/<name>-$D.txt
```

Validate before trusting a snapshot — 13 sections, none repeated:

```bash
f=baselines/<name>-$(date +%F).txt
echo "段数=$(grep -c '^##' $f) 重复=$(grep '^##' $f | sort | uniq -d)"
```

Two sections exist because a single probe was not enough:

- `listeners-user` (`lsof`) sees **only the invoking user's** processes. As a non-root
  SSH user this silently omits every root listener — sshd, screensharingd, a
  root-run DNS resolver. An empty-looking section here is a visibility gap, not a clean host.
- `listeners-all` (`netstat -anv`, column 11 = `name:pid`) covers root listeners
  **without sudo**. Column 9 is `rhiwat`, not the pid — reading it as a pid yields
  the same bogus `131072` for every row.
- `root-daemons-with-user-writable-program` encodes the privesc pattern directly:
  a root `LaunchDaemon` whose `Program` sits under `/Users`, `/tmp`, `/var/tmp` or
  `/Volumes` turns any user-level code execution into root. Found live 2026-09-12
  (`com.lbyczf.cfw.helper` → `/Users/<user>/.config/clash/service/clash-core-service`,
  unsigned, user-writable). This section must stay **empty**.
- `remote-access-services` resolves the enabled/disabled question against the launchd
  override database, not the shipped plist. `com.apple.eppc.plist` ships
  `Disabled => true` yet its Label is **`com.apple.AEServer`** — querying it by filename
  reports "not enabled" on a host where Remote Apple Events is live on 3031.

Diff on the next run:

```bash
cd ~/.claude/skills/tao-host-security-audit/baselines
ls -1t $(hostname -s)-*.txt | head -2 | tac | xargs diff -u
```
