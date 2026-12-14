#!/usr/bin/env bash
# usage: drive.sh "<binary args>" steps.txt
set -uo pipefail
BIN=${BIN:-$HOME/work/shabaka/target/release/shabaka}
ARGS=${1:-}
STEPS=${2:?steps file}
DISP=${DISP:-:99}
export DISPLAY=$DISP
pkill -f "Xvfb $DISP" 2>/dev/null; pkill -f xfce4-terminal 2>/dev/null
sleep 0.3
Xvfb $DISP -screen 0 1280x900x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
sleep 1.2
export TERM=xterm-256color LANG=C.utf8 LC_ALL=C.utf8
xfce4-terminal --geometry=118x38 --font="DejaVu Sans Mono 11" --title=shabaka \
  --hide-toolbar --hide-menubar --hide-scrollbar --disable-server -e "$BIN $ARGS" >/tmp/term.log 2>&1 &
for i in $(seq 1 40); do
  WID=$(xdotool search --name '^shabaka$' 2>/dev/null | head -1)
  [ -n "${WID:-}" ] && break
  sleep 0.25
done
[ -z "${WID:-}" ] && { echo "NO WINDOW"; cat /tmp/term.log; exit 1; }
xdotool windowfocus --sync "$WID" 2>/dev/null || xdotool windowfocus "$WID"
sleep 0.9
while IFS= read -r line; do
  [ -z "$line" ] && continue
  cmd=${line%% *}; rest=${line#* }
  case "$cmd" in
    key) for k in $rest; do xdotool key --clearmodifiers "$k"; sleep 0.30; done ;;
    type) xdotool type --delay 40 "$rest"; sleep 0.4 ;;
    sleep) sleep "$rest" ;;
    shot) scrot -o /tmp/raw.png && { magick /tmp/raw.png -trim +repage "$rest" 2>/dev/null || convert /tmp/raw.png -trim +repage "$rest"; }; echo "shot $rest" ;;
  esac
done < "$STEPS"
sleep 0.2
pkill -f xfce4-terminal 2>/dev/null
pkill -f "Xvfb $DISP" 2>/dev/null
true
