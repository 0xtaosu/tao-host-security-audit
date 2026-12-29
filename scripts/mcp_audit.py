import json, os, glob, sys

HOME = os.path.expanduser("~")
CONFIGS = [
    "~/.claude.json", "~/.claude/settings.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.cursor/mcp.json", "~/.gemini/antigravity/mcp_config.json",
    "~/.kiro/settings/mcp.json", "~/.workbuddy/mcp.json",
    "~/.workbuddy/connectors/default/mcp.json",
]
CONFIGS += sorted(glob.glob(HOME + "/Workspace/*/.mcp.json"))

def walk(obj, path=""):
    """yield (where, name, spec) for every mcpServers block anywhere in the json"""
    if isinstance(obj, dict):
        if "mcpServers" in obj and isinstance(obj["mcpServers"], dict):
            for n, s in obj["mcpServers"].items():
                yield path or "(root)", n, s
        for k, v in obj.items():
            if k != "mcpServers":
                yield from walk(v, f"{path}/{k}" if path else k)

seen = {}
for c in CONFIGS:
    p = os.path.expanduser(c)
    if not os.path.isfile(p):
        continue
    try:
        d = json.load(open(p))
    except Exception as e:
        print(f"!! unparseable: {c} ({e})"); continue
    rows = list(walk(d))
    if not rows: continue
    print(f"\n=== {c}  ({len(rows)} server(s)) ===")
    for where, name, spec in rows:
        cmd = spec.get("command", "")
        args = spec.get("args", []) or []
        url  = spec.get("url") or spec.get("serverUrl") or ""
        env  = spec.get("env", {}) or {}
        envk = ",".join(sorted(env.keys())) if env else "-"
        line = f"{cmd} {' '.join(map(str,args))}".strip() or f"[remote] {url}"
        scope = "" if where == "(root)" else f"  [scope {where.split('/')[-1][:38]}]"
        print(f"  - {name:<26} {line[:96]}")
        if envk != "-":
            print(f"      env keys (values redacted): {envk}")
        if scope: print(f"    {scope}")
        seen.setdefault(name, set()).add(line[:96])

print("\n\n=== UNIQUE SERVERS ACROSS ALL CONFIGS ===")
for n in sorted(seen):
    for l in seen[n]:
        print(f"  {n:<28} {l}")
