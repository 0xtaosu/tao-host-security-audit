#!/bin/bash
# Host snapshot for weekly diffing. Dispatches on OS. Emits to STDOUT ONLY —
# the caller owns the redirect, so two concurrent runs can never interleave into one fd.
#   local:  bash scripts/baseline.sh > baselines/<name>-$(date +%F).txt
#   remote: ssh -o BatchMode=yes -o ConnectTimeout=15 HOST 'bash -s' < scripts/baseline.sh > baselines/<name>-$(date +%F).txt
#
# STRICTLY READ-ONLY. Every command observes; none mutates. Never add a command that
# writes, kills, enables, disables or installs anything.
# PIDs are normalised to pid=X so a reboot is not a diff.

# Does passwordless sudo work here? Recorded in ## host, because losing it silently
# shrinks what every later section can see — that must show up as a diff, not as quiet blindness.
SUDO=""; sudo -n true 2>/dev/null && SUDO="sudo -n"

mcp_section() {
  echo "## mcp"
  {
    for f in ~/.claude.json ~/.cursor/mcp.json ~/.kiro/settings/mcp.json ~/.workbuddy/mcp.json \
             "$HOME/Library/Application Support/Claude/claude_desktop_config.json"; do
      [ -f "$f" ] && echo "$f"
    done
    # Project-scoped .mcp.json files are live config too, not just the fixed dotfiles.
    find /home /root /Users -maxdepth 4 -name '.mcp.json' 2>/dev/null
  } | sort -u | while read -r f; do
    python3 -c "
import json,sys
def walk(o,out):
    if isinstance(o,dict):
        if 'mcpServers' in o and isinstance(o['mcpServers'],dict): out.update(o['mcpServers'])
        for v in o.values(): walk(v,out)
    elif isinstance(o,list):
        for v in o: walk(v,out)
walk(json.load(open(sys.argv[1])),s:={}); [print(sys.argv[1],k) for k in sorted(s)]" "$f" 2>/dev/null
  done
}

# ─────────────────────────────────────────────────────────── macOS
if [ "$(uname -s)" = "Darwin" ]; then

echo "## host"; sw_vers; uname -a
echo "probe: user=$(whoami) sudo-n=$([ -n "$SUDO" ] && echo yes || echo no)"

echo "## launchd"
for d in ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons; do
  ls -1 "$d" 2>/dev/null | sed "s|^|$d/|"
done | sort

echo "## root-daemons-with-user-writable-program"
# The privesc pattern: a root daemon whose Program sits where a normal user can rewrite it.
# MUST STAY EMPTY. Non-empty = any user-level code execution becomes root.
for p in /Library/LaunchDaemons/*.plist; do
  [ -e "$p" ] || continue
  prog=$(plutil -extract Program raw "$p" 2>/dev/null \
      || plutil -extract ProgramArguments.0 raw "$p" 2>/dev/null)
  case "$prog" in
    /Users/*|/tmp/*|/var/tmp/*|/Volumes/*) echo "$(basename "$p") -> $prog" ;;
  esac
done

echo "## helpers"; ls -1 /Library/PrivilegedHelperTools 2>/dev/null | sort

# lsof as a non-root user sees ONLY that user's sockets — root listeners are invisible to it.
# An empty-looking section here is a visibility gap, not a clean host. Hence two probes.
echo "## listeners-user"
lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1,$9}' | sort -u

echo "## listeners-all"
# netstat -anv col 11 is name:pid (col 9 is rhiwat, NOT the pid). Covers root, no sudo.
netstat -anv -p tcp 2>/dev/null | awk '$6=="LISTEN"{print $4, $11}' \
  | sed 's/:[0-9]*$/:X/' | sort -u

echo "## remote-access-services"
# Resolve against the launchd override DB, not the shipped plist's Disabled key.
# com.apple.eppc.plist's Label is com.apple.AEServer — querying by filename lies.
for s in com.apple.AEServer com.apple.screensharing com.apple.RemoteDesktop.agent com.openssh.sshd; do
  if launchctl print "system/$s" >/dev/null 2>&1; then echo "$s enabled"; else echo "$s disabled"; fi
done

echo "## authorized_keys"; ssh-keygen -lf ~/.ssh/authorized_keys 2>/dev/null || echo none
echo "## setuid"; find /Users /tmp /var/tmp -xdev -maxdepth 6 -perm -4000 -type f 2>/dev/null | sort
echo "## cron"; crontab -l 2>/dev/null
echo "## skills"; find -L ~/.claude/skills -maxdepth 2 -name SKILL.md 2>/dev/null | sort
mcp_section
echo "## firewall"; /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null

# ─────────────────────────────────────────────────────────── Linux
else

echo "## host"; hostname; uname -a
. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME"
echo "probe: user=$(whoami) sudo-n=$([ -n "$SUDO" ] && echo yes || echo no)"

echo "## listeners"
# WITHOUT sudo, ss shows no users:(()) process field for other users' sockets — the whole
# "identify the owning process before judging a port" rule collapses. Prefer privileged.
$SUDO ss -tulpnH 2>/dev/null | awk '{print $5, $7}' | sed 's/pid=[0-9]*/pid=X/g' | sort -u

echo "## docker-published"
{ docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null \
  || $SUDO docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null; } | sort

echo "## systemd-custom"
ls -1 /etc/systemd/system/ 2>/dev/null | grep '\.service$' | sort

echo "## systemd-enabled"
systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null \
  | awk '/\.service/{print $1}' | sort

echo "## user-systemd"
# Per-user units for EVERY user, not just the account we logged in as — a user-level
# systemd unit is the standard non-root persistence spot on Linux.
# The /home/*/... glob must NOT be expanded by our own shell: another user's home is
# typically 0700, the glob then matches nothing and their units vanish silently.
# Let privileged find do the walking instead.
$SUDO find /etc/systemd/user /root /home -maxdepth 6 -path '*/systemd/user/*.service' \
  -print 2>/dev/null | sort

echo "## cron"
# Enumerate the crontab SPOOL, not /etc/passwd: service accounts that own crontabs often
# sit below uid 1000 and a uid>=1000 filter silently drops them.
sp=$( $SUDO ls -1 /var/spool/cron/crontabs 2>/dev/null || $SUDO ls -1 /var/spool/cron 2>/dev/null )
for u in ${sp:-root $(whoami)}; do
  c=$( { $SUDO crontab -l -u "$u" 2>/dev/null || crontab -l -u "$u" 2>/dev/null; } \
       | grep -vE '^[[:space:]]*(#|$)' )
  [ -n "$c" ] && echo "$u: $c"
done
ls -1 /etc/cron.d 2>/dev/null | sed 's|^|cron.d/|'

echo "## authorized_keys"
for h in /root /home/*; do
  k="$h/.ssh/authorized_keys"
  if [ -r "$k" ]; then echo "-- $k"; ssh-keygen -lf "$k" 2>/dev/null
  elif $SUDO test -r "$k" 2>/dev/null; then echo "-- $k"; $SUDO ssh-keygen -lf "$k" 2>/dev/null
  fi
done

echo "## sshd-effective"
{ $SUDO sshd -T 2>/dev/null || sshd -T 2>/dev/null; } \
  | grep -iE '^(permitrootlogin|passwordauthentication|pubkeyauthentication|forcecommand|authorizedkeyscommand|authorizedkeyscommanduser|permittunnel|permituserenvironment|allowtcpforwarding)' \
  | sort

echo "## accounts-uid>=1000"
awk -F: '$3>=1000 && $3<65534 {print $1, $3, $7}' /etc/passwd 2>/dev/null | sort

echo "## sudoers"
for g in sudo wheel admin; do getent group "$g" 2>/dev/null; done
{ ls -1 /etc/sudoers.d 2>/dev/null || $SUDO ls -1 /etc/sudoers.d 2>/dev/null; } | sort

echo "## setuid-nonstd"
# setuid binaries OUTSIDE the standard bin dirs — that's where the interesting ones are.
# Container image layers and snap mounts are pruned: they hold dozens of setuid binaries
# (chfn/su/passwd/mount per layer), are root-only (0700) so no unprivileged user can
# traverse to them, and turn over on every image pull — noise that would bury a real
# finding. Pruning also keeps this find fast.
find / -xdev \
     \( -path /var/lib/containerd -o -path /var/lib/docker -o -path /var/lib/lxd \
        -o -path /var/lib/snapd -o -path /snap -o -path /var/snap \) -prune \
     -o -perm -4000 -type f -print 2>/dev/null \
  | grep -vE '^/(usr/)?(bin|sbin)/' | sort

echo "## tmp-exec"
find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm -u+x 2>/dev/null | sort

echo "## ld-preload"
# A classic rootkit hook. Expect "none".
$SUDO cat /etc/ld.so.preload 2>/dev/null | grep -v '^$'
$SUDO test -s /etc/ld.so.preload 2>/dev/null || echo none

echo "## firewall"
if command -v ufw >/dev/null 2>&1; then
  { $SUDO ufw status 2>/dev/null || ufw status 2>/dev/null; } | head -1
else
  $SUDO nft list ruleset 2>/dev/null | grep -c . | sed 's/^/nft rules: /'
fi

mcp_section
fi

# Explicit success signal: the unattended weekly routine tells "snapshot completed"
# from "ssh/host failed" purely by this exit code.
exit 0
