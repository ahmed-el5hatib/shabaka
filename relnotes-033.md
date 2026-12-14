Prebuilt binary, no toolchain needed. This is the recommended install.

**shabaka-0.3.3-x86_64-linux.tar.gz** is statically linked (musl), so it has no glibc version floor: it runs on any x86_64 Linux with a 3.2 or newer kernel. No Rust, no cargo, no rustup.

```
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.3/shabaka-0.3.3-x86_64-linux.tar.gz
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.3/shabaka-0.3.3-x86_64-linux.tar.gz.sha256
sha256sum -c shabaka-0.3.3-x86_64-linux.tar.gz.sha256
tar xzf shabaka-0.3.3-x86_64-linux.tar.gz
cd shabaka-0.3.3
```

`sha256sum -c` must print `shabaka-0.3.3-x86_64-linux.tar.gz: OK`.

The tarball holds `shabaka`, `README.md` and `INSTALL.txt`. The `.sha256` file beside it is the checksum of the tarball.

Three batches of an independent audit of the tree are in this build.

New in 0.3.3:

- **A tool that exits non-zero is not a success.** A refused deauth (aireplay-ng exits 1 without sending when the card is on another channel) is now a failure that names what the tool said, so the report stops recording frames as accepted. Same for the WPS attack and asleap. aircrack-ng exits 1 when the passphrase is not in the list, which is an answer, but a missing capture file is refused before it runs.
- **A PMKID runs the wordlist through hashcat.** It used to run aircrack-ng against a handshake capture that does not exist on that path, and a stale job check stopped the chain with "no wordlist to run". A verified PMKID now runs `hashcat -m 22000` against the 22000 file and reports the passphrase.
- **A second run in one session starts clean**: handshakes, report, PMKID verdict and client check are reset at the start of a run.

New in 0.3.2: the handshake is read at the right offset (Address 1 starts at byte 4), a short beacon no longer panics the PMF reader, each run gets its own scan and capture file, the scan stops before PMKID, and the adapter is handed back before the report is written.

New in 0.3.1: the deauth always goes to the run's target and never to the row the deauth screen has highlighted; PMKID and WPS keep what they collect instead of reporting the collection window as a failure; preparation no longer claims an install or a download it did not start.

From 0.3.0: the capture counts frames from the file itself through this project's own pcap reader instead of aircrack-ng's printed output, records the whole locked channel instead of filtering by BSSID, refuses a channel of 0, and stops any other airodump-ng on the radio; the station section of the scan CSV is read on its own terms; `--update` (or `u` on the tools screen) checks the latest release, verifies its checksum and replaces the binary; the version is in the header of every screen.
