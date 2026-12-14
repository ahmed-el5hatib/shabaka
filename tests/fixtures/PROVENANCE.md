# Real capture fixtures

These are not generated. Each file was downloaded from a public repository and
is checked in unchanged, so the parsers in `src/capture.rs` are exercised on
bytes that came off a radio.

| file | where it came from | what it holds (counted here) | what it proves |
| --- | --- | --- | --- |
| `wpa2-psk-linksys.cap` | `aircrack-ng/aircrack-ng`, `test/wpa2-psk-linksys.cap`, fetched 2026-12-14 from raw.githubusercontent.com | 499 frames, linktype 105 (802.11), 85 beacons, 6 probe responses, 4 association frames, 12 EAPOL frames = three complete M1/M2/M3/M4 rounds, RSN IE in every beacon, AKM PSK | the handshake reader counts a real four-way exchange, and the RSN reader reads a real WPA2-PSK beacon |
| `wpa.cap` | `aircrack-ng/aircrack-ng`, `test/wpa.cap`, fetched 2026-12-14 | 13 frames, linktype 119 (**Prism header**, 144 bytes in front of each frame), 1 beacon, exactly 4 EAPOL frames: M1, M2, M3, M4 | the handshake reader also works on the older Prism-header captures that aircrack-ng's own tests use |
| `wpa3-psk.pcap` | `aircrack-ng/aircrack-ng`, `test/wpa3-psk.pcap`, fetched 2026-12-14 | 24 frames, linktype 127 (radiotap), 1 beacon, RSN IE with a single AKM suite `00-0f-ac-08` (SAE), BSSID 02:00:00:00:00:00 | the RSN reader reads a real WPA3-Personal beacon and answers SAE rather than PSK |
| `pmkid-example.hc22000` | hashcat's published example hash for mode 22000 (SSID `hashcat-essid`), as quoted in `ZerBea/hcxdumptool` discussion #535, fetched 2026-12-14 | one complete `WPA*01` PMKID line | the PMKID reader counts a real line in the hashcat format. It is a published example line, **not** a file produced from a capture here, so it proves the parser reads the format and nothing about a capture producing it |
| `wep_64_ptw_01.cap` | `aircrack-ng/aircrack-ng`, `test/wep_64_ptw_01.cap`, fetched 2026-12-14 | 5100 frames, linktype 105, 326464 bytes of a real 64-bit WEP capture | kept for the WEP path. Nothing reads it yet: the WEP IV count comes from airodump-ng's CSV, not from the capture, so this file proves nothing until something reads it |

The counts above were measured here with a small independent 802.11 reader
before the files were committed, not taken from the repository that hosts them.

## What these do not cover

- No enterprise beacon (RSN with an 802.1X AKM, `00-0f-ac-01`) yet, so that
  branch of the RSN reader is still exercised by hand-written bytes only.
- No `.22000` produced from a capture: the one here is a published example
  line, and nothing here runs `hcxpcapngtool`, which is not installed.
- No `.pcapng` file: the reader speaks pcap only, and the best public WPA3
  captures are pcapng. That matters for the planned dumpcap engine, which
  writes pcapng unless it is told otherwise.
- The radio path: none of this says an adapter can capture anything. It says
  the code reads real captures correctly.
