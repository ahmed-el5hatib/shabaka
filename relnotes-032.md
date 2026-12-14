Prebuilt binary, no toolchain needed. This is the recommended install.

**shabaka-0.3.2-x86_64-linux.tar.gz** is statically linked (musl), so it has no glibc version floor: it runs on any x86_64 Linux with a 3.2 or newer kernel. No Rust, no cargo, no rustup.

```
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.2/shabaka-0.3.2-x86_64-linux.tar.gz
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.2/shabaka-0.3.2-x86_64-linux.tar.gz.sha256
sha256sum -c shabaka-0.3.2-x86_64-linux.tar.gz.sha256
tar xzf shabaka-0.3.2-x86_64-linux.tar.gz
cd shabaka-0.3.2
```

`sha256sum -c` must print `shabaka-0.3.2-x86_64-linux.tar.gz: OK`.

The tarball holds `shabaka`, `README.md` and `INSTALL.txt`. The `.sha256` file beside it is the checksum of the tarball.

New in 0.3.2, from an independent audit of the tree:

- **The handshake is read at the right offset.** Address 1 starts at byte 4; the check read from byte 6, so a frame carrying the BSSID only in Address 1 was never counted. A short beacon no longer panics the PMF reader either.
- **Each run gets its own file.** Scan and capture used fixed prefixes, so a second run in one session made airodump-ng write `-02` while every reader read `-01`, which was the previous run's file.
- **The scan stops before PMKID.** The run used to start `hcxdumptool` while airodump-ng was still hopping on the same radio.
- **The adapter comes back before the report is written**, so an auto report can say it was restored, and it does not re-enter monitor mode on the way out.

From 0.3.1:

- **The deauth always goes to the run's target**, never to the row the deauth screen happens to have highlighted.
- **PMKID keeps what it collects**: the collection window closing is the end of the capture, not a failure, so the conversion step runs.
- **Preparation no longer claims work it did not do.**
- **The capture counts frames from the file itself**, through this project's own pcap reader, and records the whole locked channel instead of filtering by BSSID.
- **Self-update** (`--update`, or `u` on the tools screen), and **the version in the header of every screen**.
