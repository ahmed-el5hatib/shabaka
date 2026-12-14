Prebuilt binary, no toolchain needed. This is the recommended install.

**shabaka-0.3.1-x86_64-linux.tar.gz** is statically linked (musl), so it has no glibc version floor: it runs on any x86_64 Linux with a 3.2 or newer kernel. No Rust, no cargo, no rustup.

```
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.1/shabaka-0.3.1-x86_64-linux.tar.gz
curl -LO https://github.com/ahmed-el5hatib/shabaka/releases/download/v0.3.1/shabaka-0.3.1-x86_64-linux.tar.gz.sha256
sha256sum -c shabaka-0.3.1-x86_64-linux.tar.gz.sha256
tar xzf shabaka-0.3.1-x86_64-linux.tar.gz
cd shabaka-0.3.1
```

`sha256sum -c` must print `shabaka-0.3.1-x86_64-linux.tar.gz: OK`.

The tarball holds `shabaka`, `README.md` and `INSTALL.txt`. The `.sha256` file beside it is the checksum of the tarball.

New in 0.3.1, from an independent audit of the tree:

- **The deauth always goes to the run's target.** It used to take its access point from the deauth screen's highlighted row and then overwrite the target with it, so a periodic round during the wait window could knock a different network entirely. The row never wins while a run is active, and a run with no target sends nothing.
- **PMKID keeps what it collects.** `hcxdumptool` never exits on its own, and its timeout was reported as a failure, so the conversion step never ran and a good PMKID was thrown away. The window closing is now the end of collection. Same for the WPS check with `wash`.
- **Preparation no longer claims work it did not do.** It called the install and the wordlist download with their pending sets empty, so both returned immediately while the steps said the tools were installed and the lists downloaded.
- **The capture counts frames from the file itself**, through this project's own pcap reader, instead of from `aircrack-ng`'s printed output. The capture also records the whole locked channel instead of filtering by BSSID: a filter that does not match what the radio sees used to produce an empty file from a capture that was running.
- **Self-update** (`--update`, or `u` on the tools screen), and **the version in the header of every screen**.
