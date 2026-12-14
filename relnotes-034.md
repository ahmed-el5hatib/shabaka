Prebuilt binary, no toolchain needed. This is the recommended install.

**shabaka-0.3.4-x86_64-linux.tar.gz** is statically linked (musl), so it has no glibc version floor: it runs on any x86_64 Linux with a 3.2 or newer kernel. No Rust, no cargo, no rustup.

The README's install commands resolve the newest release for you, so they never name a version:

```
mkdir -p ~/shabaka && cd ~/shabaka && url=$(curl -fsSL https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest | grep -o 'https://[^"]*x86_64-linux\.tar\.gz' | head -1) && curl -fsSLO "$url" && tar xzf "$(basename "$url")"
cd ~/shabaka && sha=$(curl -fsSL https://api.github.com/repos/ahmed-el5hatib/shabaka/releases/latest | grep -o 'https://[^"]*x86_64-linux\.tar\.gz\.sha256' | head -1) && curl -fsSLO "$sha" && sha256sum -c "$(basename "$sha")"
```

`sha256sum -c` must print `OK`. From this version onward, `./shabaka --update` is the only step needed after that.

What is in this build: the capture counts frames from the file itself through this project's own pcap reader and records the whole locked channel instead of filtering by BSSID; the station section of the scan CSV is read on its own terms; the deauth always goes to the run's target; PMKID and WPS keep what they collect; a PMKID runs the wordlist through hashcat; a tool that exits non-zero is a failure, not a success; each run gets its own scan and capture file, the scan stops before PMKID, the adapter is handed back before the report is written, and a second run starts clean; the WEP capture, the builder cursor, the wordlist download path, `q` while typing and the monitor interface choice are fixed; `--update` and the version in the header.
