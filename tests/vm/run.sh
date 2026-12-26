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

for ((i = 0; i < 300; i++)); do                       # 75 minutes at most
  sleep 15
  [ -f "$work/out/done" ] && break
  kill -0 $vm 2>/dev/null || { echo "The virtual machine stopped by itself"; break; }
  if ((i % 8 == 0)); then echo "screendump $work/shots/$(printf %03d $i).png -f png" | socat - unix-connect:"$work/monitor" > /dev/null || true; fi
done
if [ ! -f "$work/out/done" ]; then
  echo "FAIL  not finished in time. What the screen says, every 10 minutes and at the end:"
  echo "screendump $work/shots/last.png -f png" | socat - unix-connect:"$work/monitor" > /dev/null 2>&1 || true; sleep 2
  for f in $(ls "$work"/shots/*0.png "$work"/shots/last.png 2>/dev/null); do echo "--- $(basename "$f"): $(convert "$f" -resize 1x1 -format 'average colour %[hex:p{0,0}]' info: 2>/dev/null)"; tesseract "$f" - 2>/dev/null | grep -v '^ *$' | head -25 || true; done
  exit 1
fi
echo; echo "##### Result"; tail -qn1 "$work"/out/*.txt
if grep -h "^FAIL" "$work"/out/*.txt; then exit 1; fi
[ "$(tr -dc 0-9 < "$work/out/done")" = 0 ]
