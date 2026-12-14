# shabaka - Wi-Fi audit toolkit

## Legal and ethical use

shabaka sends deauthentication frames, runs a WPS attack, captures handshakes, and can put a
second access point on the air carrying your network's name. All of that is lawful only on a
network you own, or one you have explicit written permission to test.

If it is not your network and you do not have that permission in writing, do not run it
against it. Deauth frames knock real devices off a real network, and a captured handshake is
an offline attack on somebody's password: neither is a harmless read. This is the boundary of
what the tool is for, and it is why the flow asks you to pick the network from the scanned
list and states the frame count before it sends anything.

Four screens do more than listen, and each one says so before it starts:

- **WPS** sends registrar messages at one access point, and the PIN path can lock its WPS
  setup until it is power-cycled.
- **WEP** joins the network and replays traffic to make it generate the packets the key comes
  from. That is active interference with a live network.
- **Enterprise** puts a twin of the target on the air with a RADIUS of its own, and a client
  that trusts any certificate will hand it a challenge and a response. It stays off until the
  target's name is typed back, and it is armed for that one name only.
- **Portal test** stands up a lookalike network and a page that asks for a password, to count
  how many devices on the network would type into it. It is described in full below; the
  submitted value is never read or kept.

Testing a network you do not control can be a criminal offence where you live, and it can
break the terms you agreed to with your provider. Knowing which rules apply to you is your
responsibility, not the author's. Nothing here is legal advice.

The same boundary applies to the Devices screen: it discovers devices, checks which ports
answer and gives you the hardening line. It never logs in to, authenticates against, or
changes a device on the network.

```
el5hatib
github.com/ahmed-el5hatib
```

A guided terminal run over the aircrack-ng toolchain: find the adapter, put it in monitor
mode, scan, lock a channel, capture a handshake, run a wordlist, then hand you the fix. Built
for testing your own network.

Rust, ratatui, one screen per step.

## What it is for

Manual Wi-Fi testing is eight or ten commands whose output you have to read in three different
formats, and whose failure modes are silent: the capture that looks fine but has no handshake
in it, the adapter left in monitor mode afterwards, the network that is not yours. shabaka
turns that into one guided run that says what it is doing, checks its own work, and writes it
down.

It also covers the paths a passphrase capture does not reach: WPS with pixiedust, the WPA3
posture and its transition mode, WEP for the access points that still answer it, and
WPA2-Enterprise, where there is no shared passphrase to capture at all.

## Install

No Rust toolchain needed: the release binary is static. Five commands, in this order, from a fresh
shell. None of them names a version: each asks GitHub for the newest release and works from that, so
these lines do not go stale when a new build is published. Each starts with `cd`, so it also works
pasted into a new terminal on its own. All they need is `curl` and `tar`, which every Kali has.

### 1. Download and extract the newest release

```bash
mkdir -p ~/shabaka && cd ~/shabaka && url=$(curl -fsSL https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest | grep -o 'https://[^"]*x86_64-linux\.tar\.gz' | head -1) && curl -fsSLO "$url" && tar xzf "$(basename "$url")"
```

That leaves `~/shabaka/shabaka-<version>/` holding the binary `shabaka`, this README and
`INSTALL.txt`. The binary is built for `x86_64-unknown-linux-musl`, so it is statically linked and
has no glibc floor: it starts on any x86_64 Linux with a 3.2 or newer kernel.

### 2. Verify the checksum

```bash
cd ~/shabaka && sha=$(curl -fsSL https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest | grep -o 'https://[^"]*x86_64-linux\.tar\.gz\.sha256' | head -1) && curl -fsSLO "$sha" && sha256sum -c "$(basename "$sha")"
```

It must print `<tarball name>: OK`. If it prints `FAILED`, the download is truncated or was
replaced: delete both files, run the two commands again, and do not run the binary.

### 3. See what this machine has

```bash
cd ~/shabaka/shabaka-*/ && sudo ./shabaka --probe
```

`--probe` prints the environment report and exits. This is the real output from a machine with no
wireless card and none of the tools installed (the version line is whatever build you downloaded):

```
shabaka 0.3.4 preflight
kernel: 7.3.4

adapters
  none

toolchain
  airmon-ng    missing
  airodump-ng  missing
  aireplay-ng  missing
  aircrack-ng  missing
  iw           missing
  rfkill       missing

privileges
  root=false  capeff=0x0

notes
  - no wireless adapter on this machine
  - iw is not installed, so monitor-mode support cannot be read
  - no capabilities in this process, so monitor mode and raw capture cannot start
  - missing tools: airmon-ng, airodump-ng, aireplay-ng, aircrack-ng, iw, rfkill
```

A good answer on a machine with a card plugged in has all four of these:

- an adapter listed under `adapters`, with its driver, its chipset and `monitor mode: supported`;
- the four aircrack-ng tools under `toolchain` with a path beside each, not `missing`;
- `root=true` under `privileges` (that is what `sudo` buys);
- a `notes` list with nothing in it naming a missing tool.

Run the same command again after "The aircrack-ng tools" below. The `missing` lines are exactly what
that step fixes, so before-and-after is a real check rather than a guess.

### 4. Start it

```bash
cd ~/shabaka/shabaka-*/ && sudo ./shabaka
```

Preflight is the first screen. It should show `[ ok ]` on adapter, monitor mode, toolchain and
privileges. The header shows the version you are running. "First run, step by step" below walks the
rest of the flow, screen by screen.

To walk every screen with no radio at all, each step marked simulated:

```bash
cd ~/shabaka/shabaka-*/ && sudo ./shabaka --sim
```

### 5. Update it later

```bash
cd ~/shabaka/shabaka-*/ && ./shabaka --update
```

From this version onward this is the only step: it asks GitHub for the newest release, and when that
release is newer it downloads the tarball, checks it against the published `.sha256`, and only then
replaces the binary. The new one is written beside the old one and renamed into place, so a failed
download, a wrong checksum or a full disk leaves the build you were running untouched. When the
checksums differ it refuses and prints both. It needs no `sudo` when the binary sits in a folder you
own, and it says so plainly, with the command to run, when it does. It prints the version it moved
from and to. The copy that is running keeps running the old build; the next start is the new one.
The same check is `u` on the tools screen.

### The aircrack-ng tools

The binary runs without them and tells you what is missing; it cannot touch a radio without them.
One apt call installs every package in the tools table, each named once:

```bash
sudo apt update
sudo apt install -y aircrack-ng hcxdumptool hcxtools reaver bully hostapd-wpe asleap wifite bettercap mdk4 kismet hashcat network-manager iw rfkill
```

That is the same line the app builds itself from its tools table, so it is not a command this
project invented. Inside the app, `o` opens Tools and `i` prints that exact command and runs it
after one Enter, asking apt only for what is actually missing. Use whichever suits you; the package
list is identical.

If you only want the main flow to work, the aircrack-ng suite is the only hard requirement:

```bash
sudo apt install -y aircrack-ng
```

Then check what arrived:

```bash
cd ~/shabaka/shabaka-*/ && sudo ./shabaka --probe
```

### Troubleshooting

**apt fails on one repository while the rest work.** The output names a mirror and says something
like "Failed to fetch ... Connection failed" or "404", then apt gives up on the whole run.

- What it is: one mirror listed in `/etc/apt/sources.list`, or in a file under
  `/etc/apt/sources.list.d/`, is down or has moved. It is not a broken network and not a missing
  package, which is why the same command works for other people.
- What to do: find the line naming that mirror, put a `#` at the start of it, then

```bash
sudo apt update
sudo apt install -y aircrack-ng
```

  When the mirror is back, remove the `#`, or replace that mirror with another from your
  distribution's list. `grep -rn "^deb" /etc/apt/sources.list /etc/apt/sources.list.d/` shows every
  line you can comment out.

**`shabaka: command not found` after extracting.** The binary is inside the extracted folder, not on
`PATH`. Run it by path: `cd ~/shabaka/shabaka-*/ && sudo ./shabaka`.

**"not root" in the status bar.** Monitor mode and anything that sends frames need root:
`cd ~/shabaka/shabaka-*/ && sudo ./shabaka`.

**`Error opening terminal`, or the screen stays blank when it is run from a script.** It is a
full-screen terminal app and needs a real TTY. Run it in a terminal window, not through a pipe or a
cron job. `--audit` is the mode built for cron.

**A 5 GHz network is missing from the scan.** Check the cards table (`u`). A 2.4 GHz only card, the
RT3070 for instance, cannot see 5 GHz at all, and the scan will not list what the card cannot hear.

**The install line above fails with a rate limit from GitHub.** The releases API allows a few
requests an hour per address. `curl -fsSL https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest`
shows what it said; waiting a few minutes is enough.

The apt commands in this section were not run in the environment this project was built in, which
had no package manager and no wireless card. They are the standard commands for the failures
described, and the app prints the same install line itself before running it.

### Build from source instead

For anyone who wants to change something, or cannot use the binary:

```bash
git clone https://github.com/ahmed-el5hatib/shabaka
cd shabaka
cargo build --release
sudo ./target/release/shabaka
```

That build links against the glibc on the machine that builds it, so a binary built on a newer
distribution will not start on an older one. The release binary is built for
`x86_64-unknown-linux-musl`, which is what makes it static; that needs the musl target:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
sudo ./target/x86_64-unknown-linux-musl/release/shabaka
```

That `rustup` line is the one thing the source path needs that the binary path does not: the
distribution's `cargo` package does not carry `rustup`, so if `rustup: command not found` comes
back, install Rust from rustup.rs first. This is the same step that failed on the first machine
this was tried on, and it is why the prebuilt binary is the recommended install.

## Flags

```bash
--sim      walk every screen with no radio; every step is marked simulated
--probe    print what this machine can actually do and exit
--audit    scan the LAN, diff the stored baseline, write a report, exit (for cron)
--version  version and signature
--update   check the latest release, verify its checksum, replace this binary
--help     usage
```

## Tests

`cargo test --release`. The suite covers the airodump CSV, aircrack output, wash and reaver
parsers, the pcap reader, the PMF and RSN readers, four-way handshake classification, the capture
strategy, the auto strategy, WPS path order, WPA3 posture, WEP IV counting, hostapd-wpe config
rewrite and log parsing, the portal page and hit tally, rogue access point detection, the wordlist
builder, baseline diff, evil-twin detection, candidate check and device flags, plus the parsers run
over the real captures in `tests/fixtures/`. Two of the tests kill a real process to prove the panic
hook and the SIGTERM path restore the adapter.

## First run, step by step

These are the commands from the prebuilt binary. If you built from source instead, it is
`./target/release/shabaka` in the clone; everything else is the same.

1. `sudo ./shabaka --probe`. You want: an adapter listed, "monitor mode:
   supported", the four aircrack-ng tools found, `root=true`.
2. `sudo ./shabaka`. The Preflight screen should show `[ ok ]` on adapter,
   monitor mode, toolchain and privileges.
3. `a` Adapters, Enter. The adapter is marked selected.
4. `m` Monitor mode, Enter. The monitor interface name appears (usually `wlan0mon`), and
   "holding the card" names NetworkManager, wpa_supplicant, systemd-networkd or iwd.
5. `s` Scan, Enter, ten seconds. Your own network should be listed with the right BSSID and
   channel. If two access points advertise the same name, the screen says so.
6. `t` Target: arrows to your network, Enter. "locked: <ssid> on channel N".
7. `h` Handshake, Enter. Watch four lines: pmf, client, strategy, phase. Success is phase
   `done` and verified `M1+M2... complete`.
8. `l` Wordlist, Enter on the starter list. A passphrase or "not in dictionary"; both are
   real results. `c` checks a candidate passphrase before you set one.
9. `n` Devices, Enter. What is on the LAN and what it exposes, each with the one-line fix.
10. `r` Report, Enter. Writes `report.md` with what the run proved and what to change.

At the end the adapter must be back in managed mode. If it is not:
`sudo airmon-ng stop wlan0mon` then `sudo nmcli device set wlan0 managed yes`.

## The screens

<!-- screenshots:begin -->
Every screenshot below is the real binary in a real terminal, driven with real key presses under a
virtual display. They come from the built-in demo engine until the first run on a wireless card:
`sudo ./scripts/capture-screenshots.sh --ssid <your network>` replaces them with real captures and
rewrites this paragraph.
<!-- screenshots:end -->

| key | screen | what it does |
| --- | --- | --- |
| p | Preflight | adapter, monitor-mode support, toolchain, privileges, and what each means |
| a | Adapters | pick the card |
| m | Monitor mode | enable, release the card from the network manager, restore on the way out |
| s | Scan | BSSID, SSID, channel, band, encryption, signal, clients; evil-twin warning; signal trace |
| t | Target | pick one, lock the channel and band |
| h | Handshake | the capture strategy: PMF, client, frames per round, verify |
| d | Deauth | pick the network from the list, stated frame count, bounded rounds |
| k | PMKID | capture without a client, the path when PMF is on |
| w | WPS | which access points answer WPS, then pixiedust first and the PIN as the fallback |
| 3 | WPA3 | the RSN element: SAE, PSK, both, or neither, and what transition mode means |
| e | WEP | the old access points: fake auth, arp replay, IVs, then the key |
| x | Enterprise | twin with a rogue RADIUS, off until the target's name is typed back |
| g | Rogue AP | lookalike names, an open twin of a secured network, and a portal check |
| c | Portal test | lookalike network and page: who reaches it, who types into it |
| l | Wordlist | run a list, check a candidate passphrase, export for hashcat |
| b | Builder | download, merge, dedupe, mutate; states count, size and time before it builds |
| o | Tools | 19 tools, found or missing, the exact apt line, install only after `yes` |
| n | Devices | who is on the network, open ports, allowlist, per-device flags with fixes |
| v | Coverage | signal per network over time, weak spots in red |
| r | Report | the session written down, plus what to change |
| u | Cards | will this adapter do monitor mode and injection, and where each row comes from |
| A | Auto test | pick one network, then the whole chain runs itself |

`?` on any screen shows every key that screen answers to, including the ones that work everywhere
(`y` to copy, `?` for the list, `esc` back, `q` quit), and it takes every key while it is open so a
stray Enter does not start something behind it. Esc or `?` closes it.

`y` on any screen with a result puts it on the clipboard: the recovered passphrase on Wordlist, the
hashcat line on Handshake and PMKID, the BSSID of the network you picked on Scan, Target and Deauth,
the whole report on Report. It uses `wl-copy` on Wayland, otherwise `xclip`, otherwise `xsel`, and
the status bar names the one that took it. The text goes in on the tool's stdin, so it never shows
up in the process list and no temporary file is written.

### Menu

The run list, and on the right what this machine actually has: adapters, the toolchain, and
whether the process is root. The letter beside each step jumps straight to it.

![The menu, with the banner and the environment panel](docs/screenshots/menu.png)

### Preflight

Four checks with the reason attached to each: adapter present, monitor mode supported, the
aircrack-ng suite found, and privileges. "What this means" is the part worth reading before
anything else runs.

![Preflight, with the four checks and the notes under them](docs/screenshots/preflight.png)

### Adapters

One row per wireless interface, with the driver and whether it can do monitor mode. Enter
selects it; nothing else on this screen touches the card.

![The adapters screen with one simulated adapter selected](docs/screenshots/adapters.png)

### Monitor mode

Enter puts the card into monitor mode and hands it back on the way out. The screen names which
program is holding the card, because that is what makes `airmon-ng` fail on a stock Debian
install.

![Monitor mode, with the interface name and who is holding the card](docs/screenshots/monitor-mode.png)

### Scan

Access points with BSSID, channel, band, encryption, signal and client count. When one name is
advertised by two different BSSIDs, the footer says so and names the tells: channel, encryption,
signal, hardware prefix.

![The scan list, with the evil twin warning in the footer](docs/screenshots/scan.png)

### Target

The same list, one row picked. Enter locks the channel and band, so the capture does not hop.

![The target screen with one network locked](docs/screenshots/target.png)

### Handshake

The capture strategy as four readable lines: PMF, the client it picked, the frame budget, and
the phase. The last line is the verification: how many EAPOL frames are in the file and which
of M1-M4 were seen. `done` plus `complete` is the only success.

![The handshake screen after verification: phase done, four EAPOL frames, complete](docs/screenshots/handshake.png)

### Deauth

The network is picked from the scanned list, the frame count is stated before anything is
sent, and the rounds are bounded.

![The deauth screen with the network and the frame count](docs/screenshots/deauth.png)

### PMKID

The path when PMF is on and deauth is ignored: no client needed, one capture, then the hashcat
export.

![PMKID capture, with the tool's own output](docs/screenshots/pmkid.png)

### WPS

`wash` first, then two attack paths in a fixed order. **Pixiedust** is the first one because it
is offline: it takes the M1/M3 exchange and attacks the registrar's nonce, so it needs no PIN
guesses and cannot lock the access point. The **PIN** path is the fallback, and it is the slow
one: it guesses against the live registrar and locks the AP after a few wrong tries. The
screen reports which path worked and how long it took.

![WPS: two access points from wash, and pixiedust recovering the passphrase in 9 seconds](docs/screenshots/wps-pixiedust.png)

### WPA3

Enter reads the RSN information element for the target out of the scan capture and names the
AKM suites rather than the summary airodump prints. SAE only is the good answer. **SAE and PSK
together is the finding**: the network offers both, so a client that asks for WPA2 is served
WPA2, and from there the passphrase falls to the same offline attack as any WPA2 network. An
SAE flood is a denial of service against everyone on the network, not a test of the passphrase,
so shabaka does not do it.

![WPA3 screen on a network in transition mode, with the finding and the change](docs/screenshots/wpa3-transition.png)

### WEP

For the old access points that still answer it: fake authentication, arp replay to make the
network generate traffic, the IV count, then `aircrack-ng`. The key is not the point and the
screen says so.

![The WEP screen with the IV count complete and the key recovered](docs/screenshots/wep.png)

### Enterprise

WPA2-Enterprise has no shared passphrase to capture, so the weak point is the client's trust in
the RADIUS server. This screen puts a twin of the target on the air with a RADIUS of its own,
and a client that accepts any certificate hands over an MSCHAPv2 challenge and response, which
`asleap` then attacks offline.

It is off by default and it stays off until the target's name is typed back, which arms it for
that one name for that run only. Changing the target disarms it.

![The enterprise twin running, with one captured exchange](docs/screenshots/enterprise.png)

![The same exchange cracked offline, with the password](docs/screenshots/enterprise-cracked.png)

### Portal awareness test

A lookalike network carrying the target's name, and a page that asks for a password. The point
is the count: how many devices on the network would type a password into a page that appeared
by itself. That count is the case for WPA3 and for training, and it is the whole value.

What it records: the time, the device's address, and which of two events happened (the page was
served, or something was submitted). What it never records: the submitted value. The request
body is drained straight to the void as it arrives, so no password is kept in memory, in a log,
or in the session folder. There is a test for that: the value is posted to a live server on the
loopback and then looked for in everything the server kept.

It is off by default, armed only by typing the target's name back, and it is for a network you
own or have written permission to test. Serving the page is not the same as a full captive
portal: for devices to pop it up by themselves you still need DHCP and a DNS answer pointing at
this machine, which the tool does not set up.

![The portal awareness test: three devices reached the page, one sent something](docs/screenshots/portal-test.png)

### Rogue AP

Detection only. It looks at what the scan already holds for lookalike names, an open twin of a
secured network, and an open network advertising itself as free or guest access. It also makes
one unauthenticated GET to this machine's own gateway to see whether that gateway answers with
a login page, which is the check for "is the network I am on right now showing me a portal".

![The rogue access point screen with the findings and the portal check](docs/screenshots/rogue-ap.png)

### Wordlist

The lists in the session folder, the crack run, a candidate passphrase check, and the hashcat
export line. A passphrase found and "not in dictionary" are both real results.

![The wordlist screen after a run that found the passphrase: KEY FOUND! [ Ahmed2024 ]](docs/screenshots/wordlist.png)

### Installing everything at once

On a fresh machine the Tools screen has one key for the whole set: `i` prints the complete
`sudo apt install -y ...` line it is about to run, one apt call with each package named once, and
asks once. Enter runs it; afterwards detection runs again and any tool that is still missing is named
with its own install line, so a package the repositories do not carry does not stop the rest.
Preflight says the same thing in one line when tools are absent, so a first run does not have to
find the Tools screen on its own.

![The Tools screen with the whole batch command printed before it runs](docs/screenshots/tools-batch.png)

### Builder

Lists live in one folder shared by every session, `~/.local/share/shabaka/wordlists` (0700), so a
list is downloaded once and used by every run after it, and anything he drops in there by hand shows
up on the screen with its size. The path is printed on the Builder screen.

`d` downloads the default set and `D` adds the optional sources. Either way the real total size and
the destination are printed first and one Enter starts it. A download goes to a temporary name and is
moved into place only when it is complete, so a failed or partial one leaves nothing behind, and a
file already there at the right size is skipped so a re-run resumes. Each list gets a `.sha256` file
written next to it recording what actually arrived: where a source publishes no checksum of its own,
the screen says exactly that rather than showing a verification that did not happen, and our own hash
is still there to catch a later corruption or compare two machines. A list that lives inside a
repository is resolved through the API at a pinned commit, and if it is not there it is skipped and
said to be skipped, never replaced with a differently named list.

Sources, mutations, and the count, size and estimated time before it builds anything. Nothing
is downloaded until you ask for it. In this shot two sources are selected but not downloaded,
so the plan is refused and says which file is missing, which is the point: the count comes
before the build, and a missing source stops it rather than producing a list that is not what
the screen promised.

![The builder with the Egyptian profile and its sources, and the plan refused for a missing source](docs/screenshots/builder.png)

### Tools

19 tools, each with what it is for and whether it is installed. Enter shows the exact `apt`
line; nothing is installed until `yes` is typed.

![The tools screen listing every tool as missing on this machine](docs/screenshots/tools.png)

### Devices

Who is on the network, which ports answer, which devices are on your allowlist, and one line per
device with the fix. Discovery and port checks only: nothing here logs in to a device.

![The devices screen with one device selected and its flags](docs/screenshots/devices.png)

### Coverage

Signal per network over time, one column per sample. Green is strong, yellow is usable, red is a
weak spot.

![Coverage, with one column per scan sample](docs/screenshots/coverage.png)

### Report

The session written down from what was actually logged: evidence first, then one numbered
finding per thing the run proved, each with the change that fixes it. Up and down scroll it.

![The report, evidence section](docs/screenshots/report.png)

![The report, findings and fixes](docs/screenshots/report-findings.png)

### Auto test

Pick one network with the arrows and press Enter. Everything after that runs on its own: monitor
mode, the scan, locking the channel, the capture, the handshake, the wordlist, the report, and the
adapter handed back at the end. Nothing is asked once it starts. Whether it sends deauth frames at
your network is a decision from evidence, and the reason is written in the run log: PMF on means it
goes for the PMKID instead, no client visible means there is nothing to knock off, a client with PMF
off means a few frames then the capture. A 2.4 GHz only card keeps the scan on 2.4 GHz. Settings has
one toggle, "ask before deauth", off by default, for anyone who wants the question back. `s` stops
the run and still hands the adapter back. The manual screens are unchanged: this is the same steps
driven from one place.

![Auto test, with the network picked](docs/screenshots/auto-test.png)

![Auto test, the question, which only appears with "ask before deauth" turned on](docs/screenshots/auto-test-prompt.png)

![Auto test, the finished chain and the adapter back in managed mode](docs/screenshots/auto-test-done.png)

### Cards

The question before anyone installs a driver: will this adapter do monitor mode and injection on
Linux. One row per chipset, with the driver, the kernel it landed in, the bands, and a status for
monitor mode and for injection. Every row prints the page it came from. The strongest word a row
uses is "reported working, not verified by me"; "supported" is kept for a row whose driver's own
documentation says so, and no row has that yet. Where the sources disagree the row says "uncertain"
and the note carries both sides, which is what the MT7921au row does: mt76 is listed as doing
monitor mode and injection, and the same page carries a note dated 2025-12-14 that monitor mode is
broken in the mt7921u driver as of kernel 6.18.

![The cards table, with the sources for the selected row](docs/screenshots/cards.png)

![The MT7921au row, which is marked uncertain and says why](docs/screenshots/cards-mt7921.png)

### Capturing these on your own machine

```
sudo ./scripts/capture-screenshots.sh --ssid "YourNetwork"            # passive screens
sudo ./scripts/capture-screenshots.sh --ssid "YourNetwork" --active   # and the active ones
```

It builds, opens a virtual display, drives the real engine with real key presses, writes the
PNGs over the ones in `docs/screenshots/`, records which came from a real run in
`docs/screenshots/SOURCES.tsv`, rewrites the paragraph above, and commits. `--active` sends
frames at your own access point and puts a second network on the air with its name, so it
counts down for eight seconds first. Every exit path sends SIGTERM, which restores the adapter.

## The capture step, which is the point

1. Lock the channel and band before capture. No hopping.
2. Read PMF (802.11w) out of the beacon in the capture itself (RSN information element,
   MFPC bit). If it is on, deauth is ignored, so it says so and goes for a natural
   reconnect or PMKID instead of spending rounds on it.
3. Pick the busiest client of that BSSID and send a stated number of frames at that client
   only, spaced, up to three rounds.
4. Verify the capture: parse the pcap, count EAPOL, classify M1/M2/M3/M4 by key
   information bits. M1 and M2 must both be present before it says "captured".
5. If it is still incomplete, retry with the next approach rather than reporting nothing.

## Passive mode

`P` on any screen puts the whole tool in passive mode: nothing is transmitted. The steps that only
listen keep working (the scan, the target list, the RSN read for WPA3, the devices list, the
coverage trace, the report), and every step that would put a frame on the air refuses and says so in
the status bar: deauth, the PMKID request, the WPS attack, the WEP path, the enterprise twin and the
lookalike page. The status bar reads "passive mode: nothing is transmitted" while it is on, the
session log records each step that was blocked, and `P` again allows them. The auto test does not
ask about deauth frames while it is on; it waits for a natural reconnect instead.

## Two rules that do not move

1. **The adapter always comes back to managed mode.** On exit, on Ctrl+C, on SIGTERM and
   SIGHUP, and on a panic: the panic hook and the signal handler both run the same restore
   plan, which stops the monitor interface and hands the card back to NetworkManager. The
   report says whether the restore ran. Every long-running child the tool starts (airodump,
   the enterprise twin, the lookalike network, the portal server) is killed on the way out, so
   nothing of shabaka's is left holding the card. A pulled adapter or a SIGKILL cannot be
   caught, and the tool does not pretend otherwise.
2. **Nothing on the LAN is attacked.** The Devices screen discovers devices, checks which
   ports answer, and gives the hardening line. It never logs in to, authenticates against,
   or changes a device on the network. Deauth runs only on a network picked from the
   scanned list, at one client, with a stated frame count. The portal page records that a
   submission happened and never reads the value.

## Recovered credentials, and where they are written

A session folder holds what the run proved, and that includes a recovered passphrase when one
was found, in the clear. That is deliberate: it is the evidence, on your machine, about your
network. It is also why the folder is created `0700` and every file in it `0600`, with no
option to widen that, and why the report says to delete the folder when the assessment is
done.

The one thing that asks first is the exported report. `x` on the Report screen asks for a file
name, and only after that name is typed does it write a full-evidence copy that carries the
plaintext. Nothing else writes a credential anywhere: no log outside the session, no debug
output, no telemetry.

## Where things live

```
~/.local/share/shabaka/sessions/<timestamp>/session.jsonl   every step, timestamped
                                           /captures/       handshakes, pmkid, airodump.log
                                           /wep/            the WEP capture and its log
                                           /enterprise/     the twin's config and hostapd-wpe log
                                           /portal/         the lookalike's config and log
                                           /wordlists/      starter, targeted, built, downloads
                                           /report.md       the end-of-run report
~/.local/share/shabaka/baseline.json                        devices and access points snapshot
~/.local/share/shabaka/known_devices.txt                    your allowlist
```

The portal hit list lives in the report and in the session log as time, device and event. The
submitted value is not written anywhere, because it is never read.

The session folder is `0700` and its files are `0600`. Delete the folder when the handover is
done: it holds a recovered credential in the clear when one was recovered.

## Scheduled audit

`--audit` is headless: scan the LAN, diff the baseline, write `audit.md`, exit. Daily:

```
15 3 * * * /path/to/shabaka --audit >> ~/.local/share/shabaka/audit.log 2>&1
```

## What has not been proven on real hardware

The parsers are tested against real captures, checked in under `tests/fixtures/` with the page each
one came from in `tests/fixtures/PROVENANCE.md`; what remains unproven is the radio path itself.
The suite caught two real defects the first time it ran. aircrack-ng's own `test/wpa.cap` ends its
exchange with a message 4 that does not set the secure bit, and the reader had been calling that a
second message 2, so a complete handshake read as incomplete. And Prism-header captures, which older
airodump-ng builds wrote and which aircrack-ng's tests use, returned nothing at all. Both are fixed,
with a test each.

- The cards table is read from published sources, not from cards this project has run. No row
  has been tested here, which is why none of them says "supported".

- 0.3.6 was found by reading the code, not by watching a card. The PMKID leg had been reading the
  previous run's capture file, so a second run in one session reported the first run's result; it
  now reads its own file per run. Nothing here has re-confirmed PMKID on real hardware since that
  change, and the same goes for the four other fixes in that release (the monitor-interface check,
  the radio handover before the PMKID and wash legs, reaver's own budget, and the channel wash
  reports). They are covered by tests against stubs; they have not been seen working on a radio.

Everything wireless. No wireless adapter, no aircrack-ng suite and no capabilities existed
in the environment this was built in, so these commands have never executed against a card:

`airmon-ng start|stop`, `airodump-ng` (scan, capture and the WEP capture), `aireplay-ng`
`--deauth`, `--fakeauth`, `--arpreplay`, `aircrack-ng` (handshake count, wordlist run and the
WEP key), `hcxdumptool`, `hcxpcapngtool`, `wash`, `reaver -K 1` and the PIN run, `bully`,
`hostapd-wpe`, `asleap`, `hostapd` for the lookalike, `nmcli device set ... managed`.

The parsers behind those screens have only seen output shaped the way the tools document it:
the reaver PIN/PSK lines, the wash table, the RSN element, the airodump IV column, the
hostapd-wpe `mschapv2:` block, the asleap password line. The pcap reader, the PMF and RSN
readers and the M1-M4 classifier have only seen pcaps built inside the tests. The restore-on-
exit path has only been exercised against the simulated engine, and the portal page has only
been exercised against a real HTTP client on the loopback.

Two things worth knowing before a real run: `hostapd-wpe`'s certificate paths differ between
packages, so the screen rewrites the packaged config when `/etc/hostapd-wpe/hostapd-wpe.conf`
exists and falls back to a built-in template when it does not; and the portal test needs DHCP
and a DNS answer of your own for devices to pop the page up automatically, which the tool does
not configure.

What has run for real: `--probe`, `--audit` (it scanned a real LAN and stored a baseline), the
tool detection, the portal HTTP server against a real client, and every screen and key path,
driven with real key presses in a real terminal under a virtual display.

Three things this pass added are proven only in simulation: the panic hook and the SIGTERM
handler run the same restore plan, but against the simulated engine, so what has run for real
is the plan, the logging and the process death, not `airmon-ng` itself. PMKID is now verified
from the hash file rather than from the tool's exit status, and that reader has only seen
hand-written 22000 lines. The CI workflow has not run yet: it goes green or red on the first
push that carries it.

The first real run is therefore testing, in this order: does airmon-ng name the monitor
interface the way the parser expects; does airodump write its CSV where we read it; does
aireplay send at one client; does the capture verify; does the restore hand the adapter
back. A failure at any step is readable from the session folder alone.
