#!/usr/bin/env bash
# Starts Windows in a virtual machine, lets it run the tests with real restarts, and prints what they say.
# Usage: run.sh <windows disk (vhd)> <work folder>. Needs qemu, genisoimage and /dev/kvm.
set -euo pipefail
vhd=$(realpath "$1"); mkdir -p "$2"; work=$(realpath "$2"); here=$(cd "$(dirname "$0")" && pwd); root=$(cd "$here/../.." && pwd)
mkdir -p "$work/cd" "$work/out" "$work/shots"
password="Aa1-$(openssl rand -hex 12)"
sed "s/@PASSWORD@/$password/g" "$here/Unattend.xml" > "$work/cd/Unattend.xml"
cp "$here/Guest.ps1" "$work/cd/"; if [ -n "${ONLY:-}" ]; then echo "$ONLY" > "$work/cd/only.txt"; fi
git -C "$root" archive --prefix=kit/ HEAD | tar -x -C "$work/cd"
genisoimage -quiet -allow-limited-size -J -joliet-long -r -V RMMTK -o "$work/cd.iso" "$work/cd"
qemu-img create -q -f qcow2 -b "$vhd" -F vpc "$work/disk.qcow2"

python3 "$here/server.py" "$work/out" & server=$!
qemu-system-x86_64 -enable-kvm -cpu host -smp "$(nproc)" -m 8G -machine pc -rtc base=localtime \
  -drive file="$work/disk.qcow2",if=ide,cache=unsafe -drive file="$work/cd.iso",media=cdrom,if=ide \
  -nic user,model=e1000 -vga std -display none -monitor unix:"$work/monitor",server,nowait & vm=$!
trap 'kill $vm $server 2>/dev/null || true' EXIT

ask() { echo "$1" | socat -t 3 - unix-connect:"$work/monitor" 2>/dev/null | tr -d '\r' | grep -v "^QEMU\|^(qemu)" || true; }
frozen=
for ((i = 0; i < 340; i++)); do                       # 85 minutes at most
  sleep 15
  [ -f "$work/out/done" ] && break
  kill -0 $vm 2>/dev/null || { echo "The virtual machine stopped by itself"; break; }
  # Windows says twice a minute that it is alive (Watch.ps1). 15 minutes of silence, restarts and the job that takes it offline included, means that the whole machine stands still
  if [ -f "$work/out/alive" ] && (($(date +%s) - $(stat -c %Y "$work/out/alive") > 900)); then frozen=yes; break; fi
  if ((i % 8 == 0)); then echo "screendump $work/shots/$(printf %03d $i).png -f png" | socat - unix-connect:"$work/monitor" > /dev/null || true; fi
done
if [ ! -f "$work/out/done" ]; then
  if [ -n "$frozen" ]; then
    echo "FAIL  Windows has not answered since $(date -r "$work/out/alive" +%H:%M:%S): the whole virtual machine stands still, not only the test"
    echo "What its processors do, twice, 5 seconds apart (the same place both times = nothing moves):"
    for t in 1 2; do ask 'info status'; ask 'info registers -a' | grep -E '^CPU#|^[RE]IP' || true; sleep 5; done
    echo "The computer it runs on: $(uptime); $(free -m | sed -n 2p); $(df -h /mnt | tail -1)"; sudo -n dmesg 2>/dev/null | grep -v '^\[ *[0-9]\.' | grep -iE "kvm|qemu|oom|hung|error" | tail -15 || true
  else echo "FAIL  not finished in time"; fi
  echo "What the screen says, every 10 minutes and at the end:"
  echo "screendump $work/shots/last.png -f png" | socat - unix-connect:"$work/monitor" > /dev/null 2>&1 || true; sleep 2
  for f in $(ls "$work"/shots/*0.png "$work"/shots/last.png 2>/dev/null); do echo "--- $(basename "$f"): $(convert "$f" -resize 1x1 -format 'average colour %[hex:p{0,0}]' info: 2>/dev/null)"; tesseract "$f" - 2>/dev/null | grep -v '^ *$' | head -25 || true; done
  exit 1
fi
echo; echo "##### Result"; tail -qn1 "$work"/out/*.txt
if grep -h "^FAIL" "$work"/out/*.txt; then exit 1; fi
[ "$(tr -dc 0-9 < "$work/out/done")" = 0 ]
