# Linux cookbook

All read-only. Prefix with `sudo -n` where noted — test `sudo -n true` first and record the
result, because losing privilege silently shrinks what every probe can see.

## 1. Identity

```bash
hostname; uname -a; . /etc/os-release && echo "$PRETTY_NAME"; uptime; id
sudo -n true 2>/dev/null && echo "sudo-n: yes" || echo "sudo-n: no (visibility reduced)"
```

## 2. Accounts

```bash
awk -F: '$3>=1000 && $3<65534 {print $1, $3, $7}' /etc/passwd | sort
for g in sudo wheel admin; do getent group "$g"; done
sudo -n ls -1 /etc/sudoers.d; sudo -n grep -rhE 'NOPASSWD|ALL=' /etc/sudoers /etc/sudoers.d 2>/dev/null
awk -F: '($2=="" ) {print "EMPTY PASSWORD: "$1}' /etc/shadow 2>/dev/null   # needs sudo
last -n 30; who -a
```

## 3. Processes

```bash
ps -eo pid,ppid,user,etimes,pcpu,pmem,args --sort=-pcpu | head -40
# root processes whose binary lives somewhere a user can write
ps -eo pid,user,args | awk '$2=="root"' | grep -E '/home/|/tmp/|/var/tmp/|/dev/shm'
# walk a parent chain to the top before judging a process
p=<PID>; while [ "$p" != 1 ] && [ -n "$p" ]; do ps -p "$p" -o pid=,ppid=,user=,args= ; p=$(ps -p "$p" -o ppid= | tr -d ' '); done
# a deleted-on-disk binary still running is a strong signal
sudo -n ls -l /proc/*/exe 2>/dev/null | grep -i deleted
```

## 4. Network

```bash
sudo -n ss -tulpn                      # WITHOUT sudo the users:(()) process field is absent
sudo -n ss -tupn state established
# Docker bypasses ufw: published ports are DNAT'd PREROUTING -> FORWARD -> DOCKER and never
# traverse ufw's INPUT chain. "ufw deny" does NOT close a published container port.
docker ps --format '{{.Names}}\t{{.Ports}}'
sudo -n iptables -t nat -S DOCKER 2>/dev/null
# a container's real listeners, read from the host (state 0A = LISTEN, port is hex)
pid=$(docker inspect -f '{{.State.Pid}}' <container>)
sudo -n awk 'NR>1{split($2,a,":"); print strtonum("0x"a[2]), $4}' /proc/$pid/net/tcp | awk '$2=="0A"'
# reachability must be proven from OUTSIDE the host
ssh other-host "nc -z -w3 <ip> <port> && echo open || echo closed"
```

## 5. Persistence

```bash
ls -1 /etc/systemd/system/*.service
systemctl list-unit-files --type=service --state=enabled --no-pager
# per-user units for EVERY user — another user's home is usually 0700, so let sudo walk it
sudo -n find /etc/systemd/user /root /home -maxdepth 6 -path '*/systemd/user/*.service'
systemctl list-timers --all --no-pager
# enumerate the crontab SPOOL, not /etc/passwd: crontab-owning service accounts are often uid<1000
for u in $(sudo -n ls -1 /var/spool/cron/crontabs); do echo "== $u"; sudo -n crontab -l -u "$u"; done
ls -1 /etc/cron.d /etc/cron.{hourly,daily,weekly,monthly} 2>/dev/null
cat /etc/ld.so.preload 2>/dev/null || echo "none (expected)"
ls -la /etc/profile.d/ /etc/rc.local 2>/dev/null
```

## 6. SSH

```bash
for h in /root /home/*; do k="$h/.ssh/authorized_keys"; sudo -n test -r "$k" && { echo "-- $k"; sudo -n ssh-keygen -lf "$k"; }; done
sudo -n sshd -T | grep -iE 'permitrootlogin|passwordauthentication|pubkeyauthentication|forcecommand|authorizedkeyscommand|permittunnel|permituserenvironment|allowtcpforwarding'
ls -l /etc/ssh/sshd_config.d/ 2>/dev/null
# The attribution oracle: per-key usage from the auth log. Separates live keys from dormant ones.
sudo -n zgrep -h 'Accepted publickey' /var/log/auth.log* 2>/dev/null \
  | sed -E 's/.*for ([^ ]+) from ([^ ]+).*(SHA256:[A-Za-z0-9+/=]+).*/\3 \1 \2/' \
  | sort | awk '{k[$1]++; u[$1]=$2; ip[$1]=ip[$1]" "$3} END{for(x in k) print k[x], x, u[x], ip[x]}' | sort -rn
```

## 7. Privilege escalation

```bash
# Prune container layers and snaps: dozens of setuid binaries per image layer, root-only (0700)
# so unreachable by an unprivileged user, and they churn on every pull.
find / -xdev \( -path /var/lib/containerd -o -path /var/lib/docker -o -path /var/lib/lxd \
     -o -path /var/lib/snapd -o -path /snap -o -path /var/snap \) -prune \
     -o -perm -4000 -type f -print 2>/dev/null | grep -vE '^/(usr/)?(bin|sbin)/'
find /etc/systemd /etc/cron.d -perm -o+w -type f 2>/dev/null     # world-writable persistence
getcap -r / 2>/dev/null | grep -v '^$'                            # file capabilities
# docker group membership == root equivalence; say so plainly
getent group docker
```

## 8–9. High-risk dirs and scripts

```bash
find /tmp /var/tmp /dev/shm -xdev -maxdepth 3 -type f -perm -u+x -exec ls -l {} \;
grep -rlE 'curl[^|]*\|[[:space:]]*(ba)?sh|base64[[:space:]]+-d|/dev/tcp/' /etc/cron.d /etc/profile.d 2>/dev/null
# npm lifecycle hooks across deployed apps
find /opt /home -maxdepth 4 -name package.json 2>/dev/null \
  | xargs grep -lE '"(pre|post)?install"|"prepare"' 2>/dev/null
```

## 12–13. History and timeline

```bash
for f in /root/.bash_history /home/*/.bash_history; do echo "== $f"; sudo -n grep -nE 'curl.*\|.*sh|wget.*\|.*sh|base64 -d|chmod \+s|nc -l|/dev/tcp/' "$f" 2>/dev/null; done
for f in /root/.bashrc /root/.profile /home/*/.bashrc /home/*/.profile; do echo "== $f"; sudo -n tail -5 "$f" 2>/dev/null; done
sudo -n find /etc/systemd /etc/cron.d /root /home -maxdepth 4 -mtime -7 -type f 2>/dev/null | head -40
```

## 15. Firewall

```bash
sudo -n ufw status verbose        # remember: this does NOT govern docker-published ports
sudo -n nft list ruleset | head -50
```
