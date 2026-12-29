# False-Positive Traps

Every entry below caused a **wrong conclusion in a real audit**. Check this list before writing any finding into the report.

## Tooling traps

### `ps | grep` matches your own scan
`ps -ax | grep -Eic 'xmrig|minerd|stratum+tcp'` returned `3` on a clean machine. All three hits were the grep/ps pipeline itself and the shell running it.
**Fix:** bracket one character per pattern — `xmri[g]`, `mine[r]d`, `stratum\+tc[p]` — and always re-print the full command line of any hit before calling it a miner.

**The bracket trick is not enough on its own.** It only defeats the grep pattern matching *itself*; it does not help when the searched word appears anywhere else in your own command line. Searching for `[d]eeplx` still matched the scanning shell, because that shell's command line contained the literal path `.../homebrew.mxcl.deeplx.plist` from an earlier line of the same script.
**Stronger fix — match the executable name, not the full command line:**

```bash
ps -axo pid,ppid,comm | awk '$3 ~ /deeplx/'     # comm = the binary, not the args
pgrep -lf '/bin/deeplx'                          # or anchor on the real install path
```

Rule of thumb: if a process "hit" has your own session/transcript path, `claude`, or the scan script in its command line, it is you.

### `lsof` ORs its filters
`lsof -nP -p 772 -i` does **not** mean "sockets belonging to PID 772". It means "PID 772 **OR** any internet socket", and returns the whole system's network activity — which reads like the process is talking to everything.
**Fix:** `lsof -nP -a -p 772 -i`. The `-a` ANDs the selectors. A daemon that looked like a live C2 client was actually holding **zero** sockets.

### `grep -L` is the inverse of `-l`
`-l` lists files **with** matches; `-L` lists files **without**. Auditing skills with `-L` produced an empty result that looked like "no malicious imports found" but actually meant "every file matched".
**Fix:** use `-l`, and sanity-check that the file count is plausible.

### Unbounded `find` from `/` times out
A 120 s tool timeout kills the command and you lose the partial result.
**Fix:** scope to `/Users /tmp /var/tmp /Library/...`, add `-xdev`, or run it as a background task and collect it later.

### `timeout` does not exist on macOS
`timeout 10 ssh ...` → `command not found`, and the whole compound command fails.
**Fix:** use `ssh -o ConnectTimeout=10 -o BatchMode=yes`.

### A 0-byte JSON config is not a finding
`~/.gemini/antigravity/mcp_config.json` failed to parse. It was empty — an unused placeholder, not tampering.
**Fix:** `stat` the size before reporting a parse failure as suspicious.

### Agent Seatbelt sandboxes make `socketfilterfw` report a false `State = 0`
Inside a macOS Seatbelt read-only sandbox (used by coding agents' default command runners), `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` exits `0` and prints `Firewall is disabled. (State = 0)` — and `--listapps` prints `Total number of apps = 0` — on a host where the Application Firewall is actually **enabled (`State = 1`)**.
**Fix:** never report the macOS firewall as disabled from a sandboxed probe. Re-check on the host outside the sandbox, and inspect `--listapps` for generic runtime interpreters (`node`, `python3`, `ruby`) granted `Allow incoming connections` (which silently exposes any dev server or MCP binding `0.0.0.0`).

### Agent Seatbelt sandboxes break `codesign --verify` trust evaluation
When a sandbox blocks IPC to `trustd`, `codesign --verify --deep --strict` fails with `invalid signature` or `CSSMERR_TP_NOT_TRUSTED` on completely valid vendor-signed apps.
**Fix:** run a control in the same environment against a stock Apple binary (`/usr/bin/true`). If `/usr/bin/true` fails trust evaluation too, the probe's trust check is sandbox-blocked — verify on the host outside the sandbox before calling any binary tampered.

## macOS-specific traps

### Listening on `127.0.0.1:9222` ≠ unauthenticated CDP takeover on Chrome 144+
Chrome 144+ with `chrome://inspect/#remote-debugging` enabled listens on `127.0.0.1:9222` and writes `DevToolsActivePort`, **without** exposing HTTP discovery (`curl -is http://127.0.0.1:9222/json/version` returns `404 Not Found`) and prompts the user in the browser UI before allowing a new DevTools session. By contrast, `--remote-debugging-port` launches or Electron / Node inspector ports (e.g. `127.0.0.1:9229`, `9230`) that return `200 OK` with `webSocketDebuggerUrl` on `/json/version` without authentication allow silent takeover by any local same-UID process.
**Fix:** probe `curl -is --max-time 2 http://127.0.0.1:<port>/json/version` (read-only HTTP metadata only — never attach to the WebSocket). Rate UI-gated Chrome `404` listeners as **LOW–MEDIUM** (still recommend a separate browser profile away from wallets and high-value sessions) and unauthenticated `/json/version` endpoints as **MEDIUM–HIGH**.

### `codesign -v` failing ≠ malicious, and unsigned ≠ malicious
Clash Verge's privileged helper failed `codesign -v` and a crude loop labelled it `UNSIGNED/INVALID`. It is in fact **signed with a hardened runtime** (`flags=0x10000`); the failure was a benign **resource-manifest mismatch** (bundle resources changed after signing — normal for helpers installed by an updater).
**Fix:** run `codesign -dv --verbose=2` for identity/authority and `codesign --verify --deep --strict` for integrity, and read the actual error. Then ask the question that decides risk: **is the file writable by a non-root user?** Root-owned `r-xr--r--` means nobody can swap it — not a privesc path no matter what the signature says.

### `Apple Development:` authority is normal for open-source apps
A setuid-root helper signed `Apple Development: <author>@…` is not a forged Apple signature — many OSS macOS apps ship with a dev cert rather than a paid Developer ID. The risk came from its **permissions** (`rwsrwsrwx`, world-writable, in a `drwxrwxrwx` directory), not its certificate.

### The app's own installer creates the setuid bits
Before concluding "an attacker set setuid root", look for the vendor's install script next to the binary. A `cmd.sh` containing `sudo chmod +s ./V2rayUTool` explains the mode completely. The correct finding is then **"insecure by design, and the app is no longer installed"** — an abandoned attack surface — not "backdoor installed".

### `KeepAlive=true` makes `kill` useless
Killing the PID of a KeepAlive daemon just respawns it, and the user thinks the cleanup failed.
**Fix:** always recommend `launchctl bootout` (`system/<label>` or `gui/$(id -u)/<label>`) **before** removing files, and say why.

### Deleting a file needs write on the *directory*
Perl-style reasoning about the file's own mode is wrong. `unlink` is governed by the parent directory's permissions. This matters both for explaining an attacker's capability and for predicting whether the user's cleanup command will work.

### Chrome extension `location` codes
`location=5` is a **component extension bundled inside Chrome.app** (PDF viewer, Cast, Web Store); `1` is a webstore install; `10` is external. Flagging 5 and 10 produced a list of "suspicious extensions" that were all Google's own.
**Fix:** only **`location=4`** (unpacked / developer mode) is a real signal.

### Fake-IP proxying hides the real destinations
With Clash in fake-IP mode, every remote address is a synthetic `198.18.x.x`. `lsof`/`netstat` output does **not** show where traffic actually goes.
**Fix:** state this limitation explicitly in the report and read the proxy's own config/log instead of pretending the addresses are real.

### Bundled/vendored binaries look unsigned
Go binaries shipped inside Homebrew formulae, Electron helpers, and Node prebuilds are frequently unsigned. Weigh **path + ownership + writability + whether an installed app claims it** far above signature status.

### A daemon can be a live root process and still be inert
A root PID with `0%` CPU, **no network sockets** and **no open files**, whose parent application is no longer installed, is an orphan — HIGH because of the root-from-user-writable-path privesc shape, not because anything is happening.
**Fix:** separate "exposure" from "activity" in the write-up. Say "门没锁，但没有人进来过" plainly.

## Reasoning traps

### Catalog ≠ configured
A connectors marketplace directory held **171** connectors; only **34** appeared in an actual MCP config. Reporting 171 as the attack surface is wrong by 5×.
**Fix:** always report both numbers, and intersect the flagged set with the configured set. Only the intersection is live.

### A `curl | bash` inside documentation is not executable
A pattern grep flagged a connector whose only hit was a PowerShell **example in `SKILL.md`** showing a cookie header. It is prose, not code.
**Fix:** open the hit and look at what kind of file and what kind of block it lives in before reporting it.

### An inline `python -c` MCP shim is usually a bootstrap
Read it in full before flagging. A shim that globs `~/.workbuddy/binaries/python/versions/*`, picks the newest interpreter and `exec`s a local `launcher.py` is a version-resolution bootstrap — benign. What would *not* be benign is one that fetches remote code.

### Self-signed conclusions about the user's own infrastructure
Before calling an SSH key, a tailnet peer, or a tunnel "unauthorized", try to attribute it: match `authorized_keys` fingerprints against the user's own `*.pub` files, match tailnet peers against the account that owns the tailnet. A key that matches the user's own laptop key is **proof of authorized access**, and saying so is a finding too.

### Things you cannot see are not things that are clean
Server-side Cloudflare Tunnel ingress, TCC-protected databases, unreadable BTM dumps, and remote-only scope all limit visibility.
**Fix:** list the blind spots in the report. Silence about a gap reads as "checked and clean".

### Do not overstate the consequence of a cleanup
Telling a user that removing an orphaned `com.lbyczf.cfw.helper` (Clash for Windows) "会影响你的代理" was wrong — they run **Clash Verge**, an unrelated project. Verify which app actually owns a component before predicting what breaks, and if you got it wrong, lead the next message with the correction.

## netstat column 9 is not the pid (macOS)

`netstat -anv -p tcp` columns: `$9`/`$10` are `rhiwat`/`shiwat` (socket buffer sizes),
`$11` is `name:pid`. Reading `$9` as a pid returns the identical value `131072` for
every row — a uniform "pid" across unrelated ports is the tell that the column is wrong.
Print one row with `awk '{for(i=1;i<=NF;i++) printf "$%d=%s\n",i,$i}'` before trusting an index.

## A launchd plist's filename is not its Label

`/System/Library/LaunchDaemons/com.apple.eppc.plist` has `Label = com.apple.AEServer`.
`launchctl print system/com.apple.eppc` therefore fails, which reads as "service disabled"
— on a host where Remote Apple Events was live and accepting connections on 3031.
Resolve enablement against `launchctl print-disabled system` plus an actual LISTEN socket,
never against the plist's own `Disabled` key (the override database supersedes it).

## `lsof -iTCP -sTCP:LISTEN` as non-root hides root listeners

Over SSH as an unprivileged user it lists only that user's sockets. sshd, screensharingd
and a root-run DNS resolver simply do not appear. Cross-check with `netstat -anv` before
concluding a host has few listeners.

## Printing a file in ranges can fabricate an "empty" section

Reviewing a generated snapshot with `sed -n '1,19p;70,101p'` skipped lines 20–69 —
the entire listeners block — which read as an empty section and nearly triggered a
bogus "the probe is broken" investigation. Check section line offsets (`grep -n '^##'`)
before concluding a section is empty.

## Linux: `ss` without privilege silently drops process attribution

`ss -tulpn` as a non-root user prints the address and port but an EMPTY `users:(())` field for
sockets it does not own. The output still looks complete — one column is just blank — so
"identify the owning process before judging a port" collapses without any error. Always
`sudo -n ss -tulpn`, and record whether privilege was available.

## Linux: a uid>=1000 filter drops crontab-owning service accounts

Enumerating cron owners from `/etc/passwd` with `$3>=1000` missed two accounts whose backup
crontabs were live, because package-created service users sit below 1000. Enumerate the spool
(`/var/spool/cron/crontabs`) instead — it is the authoritative list of who owns a crontab.

## Linux: `/home/*/...` globs don't expand into other users' homes

A home directory is typically 0700, so a glob like `/home/*/.config/systemd/user/*.service`
expands to nothing for every user but your own — and their per-user systemd units, the standard
non-root persistence spot, vanish from the report with no error. Hand the whole path pattern to
a privileged `find` and let it do the walking.

## Container image layers are full of setuid binaries

`find / -perm -4000` on a Docker host returns dozens of `su`/`passwd`/`mount` binaries under
`/var/lib/containerd/.../snapshots/*/fs/usr/bin/`. They are not a finding: the tree is root-only
(0700) so no unprivileged user can traverse to them, and they turn over on every image pull.
Left unpruned they add ~64 lines of churn to every weekly diff and will bury a real finding.

## Matching section headers is not a validated snapshot

A rewritten baseline generator reproduced all 16 section names exactly while four sections had
silently lost content (process attribution, other users' systemd units, sub-1000 crontabs,
project `.mcp.json` files). Header parity only proves the skeleton. Diff the **content** against
a known-good previous snapshot, and confirm the generator is deterministic by sampling the same
host twice — otherwise every week shows phantom changes and real ones stop standing out.
