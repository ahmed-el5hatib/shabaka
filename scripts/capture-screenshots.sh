#!/usr/bin/env bash
# Capture the README screenshots from a real run, on a machine with a wireless
# card, and commit them over the simulated ones.
#
#   sudo ./scripts/capture-screenshots.sh --ssid "YourNetwork"
#   sudo ./scripts/capture-screenshots.sh --ssid "YourNetwork" --active
#   ./scripts/capture-screenshots.sh --sim        # prove the plumbing, no radio
#
# Passive stages run on your own network: preflight, adapters, monitor, scan,
# target, wpa3, wps check, tools, devices, coverage, report. With --active it
# also runs the handshake capture, PMKID, a wordlist run, the WPS pixiedust
# path, the enterprise twin and the portal test, which send frames at your own
# access point and, for the last two, put a second network on the air. Only do
# that on a network you own.
#
# The adapter is handed back to managed mode on every exit path, including this
# script being interrupted: it sends SIGTERM to the app, which restores it.

set -uo pipefail

OUT="docs/screenshots"
SSID=""
ACTIVE=0
SIM=0
COMMIT=1
SCAN_WAIT=14
DEVICE_WAIT=30
CRACK_WAIT=40
ATTACK_WAIT=150
DISP=":97"
BIN="target/release/shabaka"
STEPS_LOG=""

# sudo does not carry the invoking user's PATH, and rustup lives in ~/.cargo/bin.
if ! command -v cargo >/dev/null 2>&1; then
  for candidate in "${SUDO_USER:+/home/$SUDO_USER/.cargo/bin}" "$HOME/.cargo/bin" /usr/local/cargo/bin; do
    if [ -x "$candidate/cargo" ]; then
      PATH="$candidate:$PATH"
      export PATH
      break
    fi
  done
fi

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --active) ACTIVE=1; shift ;;
    --ssid) SSID=${2:-}; shift 2 ;;
    --sim) SIM=1; shift ;;
    --out) OUT=${2:-}; shift 2 ;;
    --no-commit) COMMIT=0; shift ;;
    -h|--help) sed -n '2,26p' "$0"; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

# A simulated run has no radio to wait for, so the waits shrink to the minimum
# that still lets the screen draw.
PMKID_WAIT=75
ENT_WAIT=90
if [ "$SIM" -eq 1 ]; then SCAN_WAIT=4; DEVICE_WAIT=3; CRACK_WAIT=6; ATTACK_WAIT=8; PMKID_WAIT=4; ENT_WAIT=4; fi

if [ "$SIM" -eq 0 ]; then
  [ "$(id -u)" = "0" ] || die "run it as root: monitor mode needs it (or pass --sim to check the plumbing)"
  [ -n "$SSID" ] || die "name your own network with --ssid, so the target screen locks the right one"
fi

# ---- what this needs ------------------------------------------------------
missing=""
for tool in Xvfb xdotool scrot convert cargo; do
  command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if ! command -v xfce4-terminal >/dev/null 2>&1 && ! command -v xterm >/dev/null 2>&1; then
  missing="$missing terminal(xfce4-terminal|xterm)"
fi
if [ -n "$missing" ]; then
  say "missing:$missing"
  say "on Kali: sudo apt install -y xvfb xdotool scrot imagemagick xfce4-terminal"
  exit 1
fi
if command -v xfce4-terminal >/dev/null 2>&1; then
  TERM_ARGS=(xfce4-terminal --geometry=118x40 --font="DejaVu Sans Mono 11" --title=shabaka --hide-toolbar --hide-menubar --hide-scrollbar --disable-server -e)
else
  TERM_ARGS=(xterm -geometry 118x40 -fa "DejaVu Sans Mono" -fs 11 -T shabaka -e)
fi

say "==> building"
cargo build --release || die "the build failed"
[ -x "$BIN" ] || die "$BIN is not there after the build"

mkdir -p "$OUT"
WORK=$(mktemp -d)
export HOME="$WORK/home"
mkdir -p "$HOME"
export DISPLAY="$DISP"
export TERM=xterm-256color LANG=C.utf8 LC_ALL=C.utf8
mkdir -p "$OUT"
SOURCES="$WORK/sources.tsv"
: > "$SOURCES"

APP_ARGS=()
ENGINE="real"
[ "$SIM" -eq 1 ] && { APP_ARGS+=(--sim); ENGINE="simulated"; }

# ---- run the app in a real terminal on a virtual display ------------------
say "==> starting a virtual display and the app ($ENGINE engine)"
pkill -f "Xvfb $DISP" 2>/dev/null
sleep 0.3
Xvfb "$DISP" -screen 0 1280x920x24 -nolisten tcp >"$WORK/xvfb.log" 2>&1 &
XVFB_PID=$!
sleep 1.2
if command -v xfce4-terminal >/dev/null 2>&1; then
  # xfce4-terminal takes the whole command line as one string
  "${TERM_ARGS[@]}" "$PWD/$BIN ${APP_ARGS[*]:-}" >"$WORK/term.log" 2>&1 &
else
  "${TERM_ARGS[@]}" "$PWD/$BIN" "${APP_ARGS[@]:-}" >"$WORK/term.log" 2>&1 &
fi
WID=""
for _ in $(seq 1 60); do
  WID=$(xdotool search --name '^shabaka$' 2>/dev/null | head -1)
  [ -n "$WID" ] && break
  sleep 0.25
done
if [ -z "$WID" ]; then
  say "the app did not open a window; its log:"
  tail -20 "$WORK/term.log"
  kill "$XVFB_PID" 2>/dev/null
  exit 1
fi
xdotool windowfocus --sync "$WID" 2>/dev/null || xdotool windowfocus "$WID"
sleep 1.5

cleanup() {
  say "==> stopping: SIGTERM so the app restores the adapter on its way out"
  pkill -TERM -f "$BIN" 2>/dev/null
  sleep 2.5
  pkill -f "xfce4-terminal" 2>/dev/null
  pkill -f "xterm .*shabaka" 2>/dev/null
  pkill -f "Xvfb $DISP" 2>/dev/null
}
trap cleanup EXIT INT TERM

key() { for k in "$@"; do xdotool key --clearmodifiers "$k"; sleep 0.35; done; }
type_text() { xdotool type --delay 45 "$1"; sleep 0.5; }
shot() {
  local name=$1
  scrot -o "$WORK/raw.png" 2>/dev/null || { say "   scrot failed on $name"; return 1; }
  convert "$WORK/raw.png" -trim +repage "$OUT/$name.png" 2>/dev/null \
    || cp "$WORK/raw.png" "$OUT/$name.png"
  printf '%s\t%s\t%s\n' "$name.png" "$ENGINE" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >> "$SOURCES"
  say "   $OUT/$name.png ($ENGINE)"
}
session_log() {
  local f
  f=$(ls -1 "$HOME/.local/share/shabaka/sessions"/*/session.jsonl 2>/dev/null | head -1)
  [ -n "$f" ] && cat "$f"
}
# Walk the target list until the session log says this ssid is locked.
lock_target() {
  local want=$1 tries=${2:-24} i
  key t
  for i in $(seq 1 "$tries"); do
    key Return
    if session_log | grep -q "\"step\":\"target\".*$want"; then
      say "   target locked: $want"
      return 0
    fi
    key Down
  done
  say "   could not lock $want in $tries rows"
  return 1
}

# ---- passive stages -------------------------------------------------------
say "==> menu, preflight, adapters, monitor, scan, target"
sleep 1
shot menu
key p; sleep 1.2; shot preflight
key Escape; sleep 0.4
key a; sleep 0.6; key Return; sleep 0.6; shot adapters
key Escape; sleep 0.4
key m; sleep 0.6; key Return; sleep 2.0; shot monitor-mode
key Escape; sleep 0.4
key s; sleep 0.5; key Return; sleep "$SCAN_WAIT"; shot scan
key Escape; sleep 0.4
lock_target "$SSID"
sleep 0.5; shot target

say "==> wpa3, wps check, tools, devices, coverage, report"
key Escape; sleep 0.4
key 3; sleep 0.5; key Return; sleep 2.0; shot wpa3-transition
key Escape; sleep 0.4
key w; sleep 0.5; key Return; sleep "$SCAN_WAIT"; shot wps-check
key Escape; sleep 0.4
key o; sleep 1.0; shot tools
key Escape; sleep 0.4
key n; sleep 0.5; key Return; sleep "$DEVICE_WAIT"; shot devices
key Escape; sleep 0.4
key v; sleep 1.0; shot coverage
key Escape; sleep 0.4
key r; sleep 0.6; key Return; sleep 1.5; shot report

# ---- active stages --------------------------------------------------------
if [ "$ACTIVE" -eq 1 ]; then
  say ""
  say "!! --active sends frames at $SSID and, for the last two, puts a second"
  say "!! network on the air with its name. Ctrl+C in the next 8 seconds to stop."
  sleep 8
  say "==> handshake, pmkid, wordlist"
  key Escape; sleep 0.4
  key h; sleep 0.5; key Return; sleep "$ATTACK_WAIT"; shot handshake
  key Escape; sleep 0.4
  key k; sleep 0.5; key Return; sleep "$PMKID_WAIT"; shot pmkid
  key Escape; sleep 0.4
  key l; sleep 0.5; key Return; sleep "$CRACK_WAIT"; shot wordlist
  say "==> wps pixiedust"
  key Escape; sleep 0.4
  key w; sleep 0.5; key Return; sleep "$SCAN_WAIT"; key p; sleep "$ATTACK_WAIT"; shot wps-pixiedust
  say "==> enterprise twin, then the portal test (typed ssid is the confirmation)"
  key Escape; sleep 0.4
  key x; sleep 0.6; type_text "$SSID"; key Return; sleep 0.8; key Return; sleep "$ENT_WAIT"
  shot enterprise
  key c; sleep 2.5; shot enterprise-cracked
  key Escape; sleep 0.4
  key c; sleep 0.6; type_text "$SSID"; key Return; sleep 0.8; key Return; sleep "$ENT_WAIT"
  shot portal-test
  key Escape; sleep 0.4
  key g; sleep 0.5; key Return; sleep 4; shot rogue-ap
  key Escape; sleep 0.4
  key r; sleep 0.6; key Return; sleep 1.5
  key Down Down Down Down Down Down Down Down Down Down Down Down Down Down
  sleep 0.5; shot report-findings
fi

key q
sleep 1
cleanup
trap - EXIT INT TERM

# ---- what came from where -------------------------------------------------
REAL=$(awk -F'\t' '$2=="real"' "$SOURCES" | wc -l)
SIMN=$(awk -F'\t' '$2=="simulated"' "$SOURCES" | wc -l)
ADAPTER=$(./"$BIN" --probe 2>/dev/null | grep -iE "^ *(wlan|mon)" | head -1 | awk '{print $1}')
say ""
say "==> $REAL captured from the real engine, $SIMN from the simulated one"
cp "$SOURCES" "$OUT/SOURCES.tsv"
[ -n "${STEPS_LOG:-}" ] && cp "$STEPS_LOG" "$OUT/session.jsonl"

# Rewrite the README paragraph between the markers so the page tells the truth
# about where the images came from.
if command -v python3 >/dev/null 2>&1; then
  python3 - "$OUT" "$REAL" "$SIMN" "$(date -u +%Y-%m-%d)" "${ADAPTER:-adapter}" <<'PY'
import sys, pathlib
out, real, simn, day, adapter = sys.argv[1:6]
path = pathlib.Path("README.md")
text = path.read_text()
begin = "<!-- screenshots:begin -->"
end = "<!-- screenshots:end -->"
if begin in text and end in text:
    if int(real) > 0:
        block = (
            begin + "\n"
            f"Every screenshot below is the real binary in a real terminal, driven with real key presses under a\n"
            f"virtual display by `scripts/capture-screenshots.sh`. {real} of them come from a real run on a card\n"
            f"({adapter}, {day}); {simn} still come from the simulated engine and say so in the status bar, because\n"
            "they need an access point that answers the specific way that screen is about. Run the same script\n"
            "with `--active` to replace those too.\n"
            + end
        )
    else:
        block = (
            begin + "\n"
            "Every screenshot below is the real binary in a real terminal, driven with real key presses under a\n"
            "virtual display. **These were captured from the simulated engine** (`--sim`), because the machine\n"
            "this was built on has no wireless card: the status bar says \"simulated engine\" in each one.\n"
            "`sudo ./scripts/capture-screenshots.sh --ssid <your network>` replaces them with real captures on a\n"
            "machine with a card.\n"
            + end
        )
    text = text[: text.index(begin)] + block + text[text.index(end) + len(end):]
    path.write_text(text)
    print("README: screenshot block rewritten")
PY
fi

if [ "$COMMIT" -eq 1 ]; then
  say "==> committing the screenshots"
  git add "$OUT" README.md
  git -c user.name="$(git log -1 --format=%an)" -c user.email="$(git log -1 --format=%ae)" \
    commit -q -m "screenshots: captured on a real card ($REAL real, $SIMN simulated)" \
    && say "committed" || say "nothing changed, nothing to commit"
  if git push 2>"$WORK/push.log"; then
    say "pushed"
  else
    say "the commit is local; push it yourself: git push"
    tail -3 "$WORK/push.log"
  fi
fi

rm -rf "$WORK"
say "done. The adapter was restored on the way out; check with: iw dev"
