#!/bin/bash
# labtest.sh — end-to-end check for pidhide
# Run as root on a DISPOSABLE VM (kernel crash risk if DKOM is abused).
set -u
cd "$(dirname "$0")"

PASS=0; FAIL=0
ok()   { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }

echo "== build =="
make -s || { echo "build failed"; exit 1; }
gcc -O2 -Wall -o ctl ctl.c || exit 1

echo "== load =="
insmod ./pidhide.ko || { echo "insmod failed"; exit 1; }
sleep 0.3
MAJ=$(grep pidhide /proc/devices | awk '{print $1}')
[ -n "${MAJ:-}" ] || { echo "no misc major"; exit 1; }
[ -e /dev/pidhide ] || mknod /dev/pidhide c "$MAJ" 0
chmod 600 /dev/pidhide

echo "== probes =="
dmesg | tail -3 | grep -q 'pidhide: loaded' \
  && ok "module loaded" || bad "module load message missing"
if dmesg | tail -3 | grep -q 'lookup_kretprobe=1'; then
  ok "proc_pid_lookup kretprobe registered"
else
  echo "  [WARN] proc_pid_lookup probe failed — readdir hide may not work"
fi

echo "== hide a sleeping process =="
sleep 300 &
VICTIM=$!
sleep 0.3
kill -0 "$VICTIM" 2>/dev/null && ok "victim $VICTIM alive before hide"

./ctl hide "$VICTIM" | tee /tmp/ctl.out
grep -q hidden /tmp/ctl.out && ok "ioctl hide returned success" || bad "ioctl hide failed"
sleep 0.2

ps aux | awk '{print $2}' | grep -qx "$VICTIM" \
  && bad "ps aux still lists $VICTIM" || ok "ps aux no longer lists $VICTIM"
[ -d "/proc/$VICTIM" ] && bad "/proc/$VICTIM still visible" \
                       || ok "/proc/$VICTIM lookup blocked"

kill -0 "$VICTIM" 2>/dev/null && ok "process still running (only unlinked)" \
                              || bad "process was killed by hide"

echo "== unhide =="
./ctl unhide "$VICTIM" >/dev/null
sleep 0.2
ps aux | awk '{print $2}' | grep -qx "$VICTIM" \
  && ok "ps aux lists $VICTIM again" || bad "unhide did not restore"
[ -d "/proc/$VICTIM" ] && ok "/proc/$VICTIM visible again" \
                       || bad "/proc entry still blocked"
kill "$VICTIM" 2>/dev/null; wait "$VICTIM" 2>/dev/null

echo "== list / restore =="
./ctl list >/dev/null && ok "list ioctl works" || bad "list ioctl failed"
./ctl restore >/dev/null && ok "restore ioctl works" || bad "restore ioctl failed"

echo "== unload =="
./ctl restore >/dev/null 2>&1
if rmmod pidhide 2>/dev/null; then
  ok "rmmod clean"
else
  bad "rmmod failed (probe or refcount leak)"
fi
[ -e /dev/pidhide ] && echo "  [note] /dev/pidhide left behind (harmless)"

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ] || exit 1
