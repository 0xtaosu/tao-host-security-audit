# Report Template

Fill every section. Delete nothing — if a section is empty, write "无异常" plus the one line of evidence that establishes it (e.g. "no `authorized_keys` file exists").

---

## Security Verdict

- **Risk Level:** LOW / MEDIUM / HIGH / CRITICAL
- **Status:** NO CONFIRMED MALWARE / SUSPICIOUS ACTIVITY FOUND / LIKELY COMPROMISED / ACTIVE COMPROMISE
- **Host:** `<hostname>` · macOS `<version>` · scanned `<date>` · scope: local / remote-SSH
- **一句话结论：** …

> If this is a repeat run, put **Changes since `<baseline date>`** first — new/removed launchd entries, listeners, authorized keys, setuid files, MCP servers, skills, changed hashes. Then "unchanged: …" in one line.

> Risk Level rates **exposure**. It is not the intrusion verdict — state that separately at the end.

## Running Processes

Unusual or unattributed processes only; note what makes each one normal or not.

| PID | User | Process | Path | Why noted |
|---|---|---|---|---|

Root processes running from user-writable paths get their own callout.

## Network Connections

| PID | Process | Local | Remote IP / domain | Port | Assessment |
|---|---|---|---|---|---|

- Listeners on `*:` (all interfaces) vs `127.0.0.1` (local only) — list separately.
- Note if a fake-IP proxy is masking real destinations.

## Persistence

LaunchAgents / LaunchDaemons / PrivilegedHelperTools / cron / login items.

| Path | Label | Program | RunAtLoad | KeepAlive | Loaded? | Owner | Assessment |
|---|---|---|---|---|---|---|---|

Mark each as: 用户自己安装 / 系统自带 / **孤儿（应用已卸载）** / 未知来源.

## Suspicious Files

For each — no exceptions:

- **Path:**
- **File type:** (`file` output)
- **SHA256:**
- **Created / Modified:**
- **Mode / owner / parent dir mode:**
- **Signature:** (`codesign -dv` authority; `--verify --deep --strict` result)
- **Why suspicious:**
- **Associated process / daemon:**

## Browser / Wallet Risks

- Unpacked (`location=4`) extensions:
- Wallet extensions present:
- Chrome remote-debugging port 9222 listening? (bypasses Safe Storage cookie encryption)
- Non-canonical extension registrations:

## Credential Access

**只说明哪些程序尝试访问哪些凭据。绝不输出私钥 / seed / password / cookie 内容。**

- Open handles on cookie stores / keychain / `~/.ssh/id_*` / cloud creds — by process.
- **Cross-application access detected? YES / NO** ← the decisive stealer test.
- Credential files present and their permissions (existence only, never contents).
- Count of `.env` files, not their contents.

## Skills & MCP

- Skills installed (resolve symlinks; note targets outside the skills dir):
- Script files and their imports — network / subprocess / eval present?
- `settings.json` hooks present? (hooks auto-execute)
- MCP servers **configured** (per config file), with env **key names only**:
- Connector **catalog** size vs **configured** size:
- Flagged ∩ configured:

## Attack Chains

初始访问 → 落地 → 持久化 → 提权 → 横向 → 外传.

Reconstruct only chains supported by evidence. If none exist, say so directly: "没有可复原的攻击链；所有发现都是配置暴露，不是入侵痕迹。"

## Recommended Actions

1. **立即处理（Immediate）** — with the exact copy-pasteable command, `launchctl bootout` before `rm`. *Do not run it; the user runs it.*
2. **需要隔离的进程** — and the correct way to stop each (KeepAlive ⇒ bootout, not kill).
3. **需要进一步分析的文件** — path + hash; note that they must not be executed or uploaded to third-party sandboxes.
4. **建议轮换的凭据** — only those with an evidenced access path.
5. **是否需要重装系统** — 需要 / 不需要, with the reason.

### 可见性限制

What this scan could not see (fake-IP masking, TCC-protected data, server-side tunnel configs, remote-only scope, unreadable BTM).

---

## 目前是否有足够证据说明这台机器已经被入侵？

**没有发现 / 可疑 / 高度怀疑 / 确认入侵** — followed by 2–4 sentences naming the specific evidence that supports that judgment, and explicitly separating "有暴露面" from "有入侵证据".
