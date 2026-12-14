#!/usr/bin/env bash
# Drive the real binary in a real terminal under a virtual display and capture it.
# usage: shot.sh OUT.png [keysym ...]
set -uo pipefail
BIN=${BIN:-$HOME/work/shabaka/target/release/shabaka}
OUT=$1; shift
DISP=${DISP:-:99}
export DISPLAY=$DISP
pkill -f "Xvfb $DISP" 2>/dev/null; pkill -f "xfce4-terminal" 2>/dev/null
sleep 0.3
Xvfb $DISP -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
sleep 1.2
export TERM=xterm-256color LANG=C.utf8 LC_ALL=C.utf8
xfce4-terminal --geometry=116x34 --font="DejaVu Sans Mono 11" --title=shabaka \
  --hide-toolbar --hide-menubar --hide-scrollbar --disable-server -e "$BIN" >/tmp/term.log 2>&1 &
for i in $(seq 1 40); do
  WID=$(xdotool search --name '^shabaka$' 2>/dev/null | head -1)
  [ -n "${WID:-}" ] && break
  sleep 0.25
done
if [ -z "${WID:-}" ]; then echo "NO WINDOW"; cat /tmp/term.log; exit 1; fi
xdotool windowfocus --sync "$WID" 2>/dev/null || xdotool windowfocus "$WID"
sleep 0.8
for k in "$@"; do
  xdotool key --clearmodifiers "$k"; sleep 0.35
done
sleep 0.8
scrot -o /tmp/shot-raw.png || echo "SCROT FAILED"
convert /tmp/shot-raw.png -trim +repage "$OUT" || cp /tmp/shot-raw.png "$OUT"
echo "wid=$WID -> $OUT"
