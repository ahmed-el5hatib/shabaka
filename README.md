## Legal and ethical use

shabaka sends deauthentication frames and captures handshakes. That is lawful only on a
network you own, or one you have explicit written permission to test.

If it is not your network and you do not have that permission in writing, do not run it
against it. Deauth frames knock real devices off a real network, and a captured handshake
is an offline attack on somebody's password: neither is a harmless read. This is the
boundary of what the tool is for, and it is why the flow asks you to pick the network from
the scanned list and states the frame count before it sends anything.

Testing a network you do not control can be a criminal offence where you live, and it can
break the terms you agreed to with your provider. Knowing which rules apply to you is your
responsibility, not the author's. Nothing here is legal advice.

The same boundary applies to the Devices screen: it discovers devices, checks which ports
answer and gives you the hardening line. It never logs in to, authenticates against, or
changes a device on the network.

# shabaka - Wi-Fi audit toolkit

```
el5hatib
github.com/ahmed-el5hatib
```

A guided terminal run over the aircrack-ng toolchain: find the adapter, put it in monitor
mode, scan, lock a channel, capture a handshake, run a wordlist, then hand you the fix.
Built for testing your own network.

Rust, ratatui, one screen per step.

## What it is for

Manual Wi-Fi testing is eight or ten commands whose output you have to read in three
different formats, and whose failure modes are silent: the capture that looks fine but has
no handshake in it, the adapter left in monitor mode afterwards, the network that is not
yours. shabaka turns that into one guided run that says what it is doing, checks its own
work, and writes it down.

## Requirements

- Kali or Debian (tested code paths; see "what has not been proven" below).
- A wireless adapter that supports **monitor mode and injection**.
- Root.
- The aircrack-ng suite. The Tools screen shows what is missing and the exact `apt` line;
  it installs nothing without you typing `yes`.
- Optional, used when present: `hcxdumptool` + `hcxtools` (PMKID, hashcat 22000 export),
  `reaver`/`wash` (WPS check), `hashcat`, `nmcli`.

## Install and build

```
git clone https://github.com/ahmed-el5hatib/shabaka
cd shabaka
cargo build --release
sudo ./target/release/shabaka
```

Flags:

```
--sim      walk every screen with no radio; every step is marked simulated
--probe    print what this machine can actually do and exit
--audit    scan the LAN, diff the stored baseline, write a report, exit (for cron)
--version  version and signature
--help     usage
```

Tests: `cargo test --release` (27 tests: airodump CSV, aircrack output, wash, iw parsers,
pcap reader, PMF bit, four-way handshake classification, capture strategy decisions,
wordlist builder, baseline diff, evil-twin detection, candidate check, device flags).

## First run, step by step

1. `sudo ./target/release/shabaka --probe`. You want: an adapter listed, "monitor mode:
   supported", the four aircrack-ng tools found, `root=true`.
2. `sudo ./target/release/shabaka`. The Preflight screen should show `[ ok ]` on adapter,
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

## Screens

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
| w | WPS | which access points answer WPS, and whether they are locked |
| l | Wordlist | run a list, check a candidate passphrase, export for hashcat |
| b | Builder | download, merge, dedupe, mutate; states count, size and time before it builds |
| o | Tools | 17 tools, found or missing, the exact apt line, install only after `yes` |
| n | Devices | who is on the network, open ports, allowlist, per-device flags with fixes |
| v | Coverage | signal per network over time, weak spots in red |
| r | Report | the session written down, plus what to change |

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

## Two rules that do not move

1. **The adapter always comes back to managed mode.** On exit, on Ctrl+C, on a panic. The
   report says whether the restore ran. A pulled adapter or a SIGKILL cannot be caught, and
   the tool does not pretend otherwise.
2. **Nothing on the LAN is attacked.** The Devices screen discovers devices, checks which
   ports answer, and gives the hardening line. It never logs in to, authenticates against,
   or changes a device on the network. Deauth runs only on a network picked from the
   scanned list, at one client, with a stated frame count.

## Where things live

```
~/.local/share/shabaka/sessions/<timestamp>/session.jsonl   every step, timestamped
                                           /captures/       handshakes, pmkid, airodump.log
                                           /wordlists/      starter, targeted, built, downloads
                                           /report.md       the end-of-run report
~/.local/share/shabaka/baseline.json                        devices and access points snapshot
~/.local/share/shabaka/known_devices.txt                    your allowlist
```

## Scheduled audit

`--audit` is headless: scan the LAN, diff the baseline, write `audit.md`, exit. Daily:

```
15 3 * * * /path/to/shabaka --audit >> ~/.local/share/shabaka/audit.log 2>&1
```

## What has not been proven on real hardware

Everything wireless. No wireless adapter, no aircrack-ng suite and no capabilities existed
in the environment this was built in, so these commands have never executed against a card:

`airmon-ng start|stop`, `airodump-ng` (scan and capture), `aireplay-ng --deauth`,
`aircrack-ng` (both the handshake count and the wordlist run), `hcxdumptool`,
`hcxpcapngtool`, `wash`, `nmcli device set ... managed`.

The pcap reader, the PMF bit reader and the M1-M4 classifier have only seen pcaps built
inside the tests. The restore-on-exit path has only been exercised against the simulated
engine. What has run for real: `--probe`, `--audit` (it scanned a real LAN and stored a
baseline), the tool detection, and every screen and key path, driven with real key presses
in a real terminal under a virtual display.

The first real run is therefore testing, in this order: does airmon-ng name the monitor
interface the way the parser expects; does airodump write its CSV where we read it; does
aireplay send at one client; does the capture verify; does the restore hand the adapter
back. A failure at any step is readable from the session folder alone.
