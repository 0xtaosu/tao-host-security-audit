#!/bin/bash
# Weekly collector for the tao-host-security-audit skill. READ-ONLY: it snapshots and diffs.
# It never remediates, kills, deletes or reconfigures anything — and must never be taught to.
#
#   bash scripts/weekly-scan.sh            # snapshot all hosts, install, print delta digest
#   bash scripts/weekly-scan.sh --dry-run  # snapshot + diff, install nothing
#
# Exit 0 = every host snapshotted. Exit 1 = at least one host UNREACHABLE or snapshot rejected.
# An unreachable host is reported loudly and its old baseline is left untouched, so a failure
# can never be mistaken for "no changes this week".

cd "$(dirname "$0")/.." || exit 2
DRY=0; [ "$1" = "--dry-run" ] && DRY=1
D=$(date +%F)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
FAILED=(); CHANGED=(); CLEAN=(); NFAIL=0

while IFS='|' read -r name target os notes; do
  case "$name" in ''|\#*) continue ;; esac

  if [ "$target" = "local" ]; then
    /bin/bash scripts/baseline.sh > "$TMP/$name" 2>"$TMP/$name.err"; rc=$?
  else
    ssh -o BatchMode=yes -o ConnectTimeout=15 "$target" 'bash -s' \
        < scripts/baseline.sh > "$TMP/$name" 2>"$TMP/$name.err"; rc=$?
  fi

  # Reject a bad snapshot rather than install it — a truncated file installed as the new
  # reference would silently swallow next week's real changes.
  want=16; [ "$os" = "darwin" ] && want=13
  got=$(grep -c '^##' "$TMP/$name" 2>/dev/null)
  dup=$(grep '^##' "$TMP/$name" 2>/dev/null | sort | uniq -d)

  if [ "$rc" -ne 0 ] || [ "$got" != "$want" ] || [ -n "$dup" ]; then
    NFAIL=$((NFAIL+1))
    FAILED+=("$name (exit=$rc 段=$got/预期$want${dup:+ 重复段=$dup})")
    [ -s "$TMP/$name.err" ] && FAILED+=("    stderr: $(head -c 300 "$TMP/$name.err" | tr '\n' ' ')")
    continue
  fi

  prev=$(ls -1t baselines/"$name"-*.txt 2>/dev/null | grep -v "$name-$D.txt" | head -1)
  if [ -z "$prev" ]; then
    CHANGED+=("$name|__FIRST__|首次建立基线，无可对比对象")
  elif diff -q "$prev" "$TMP/$name" >/dev/null 2>&1; then
    CLEAN+=("$name (vs $(basename "$prev"))")
  else
    CHANGED+=("$name|$prev|$(diff "$prev" "$TMP/$name" | grep -c '^[<>]') 行变化")
  fi

  [ "$DRY" -eq 0 ] && cp "$TMP/$name" "baselines/$name-$D.txt"
done < hosts.conf

echo "════════ 每周主机巡检 · 快照与差异 · $D"
[ "$DRY" -eq 1 ] && echo "（--dry-run：未写入基线）"
echo

if [ "$NFAIL" -gt 0 ]; then
  echo "!!!! 无法巡检的主机 —— 这不是『无变化』，是盲区，必须处理 !!!!"
  for f in "${FAILED[@]}"; do echo "  ✗ $f"; done
  echo
fi

if [ ${#CHANGED[@]} -gt 0 ]; then
  echo "▲ 有变化的主机 —— 逐条归因后才能判定"
  for c in "${CHANGED[@]}"; do
    IFS='|' read -r n prev cnt <<< "$c"
    echo "────────────────────────────────────────── $n  ($cnt)"
    if [ "$prev" = "__FIRST__" ]; then echo "  （首次基线）"; else
      diff "$prev" "$TMP/$n" | sed 's/^/  /'
    fi
  done
  echo
fi

if [ ${#CLEAN[@]} -gt 0 ]; then
  echo "● 与上次基线逐字节一致（无需复述内容）"
  for c in "${CLEAN[@]}"; do echo "  ✓ $c"; done
  echo
fi

echo "小结: ${#CLEAN[@]} 台无变化 · ${#CHANGED[@]} 台有变化 · $NFAIL 台失败"
[ "$NFAIL" -gt 0 ] && exit 1
exit 0
