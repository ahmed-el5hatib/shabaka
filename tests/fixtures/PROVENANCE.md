# Real capture fixtures

These are not generated. Each file was downloaded from a public repository and
is checked in unchanged, so the parsers in `src/capture.rs` are exercised on
bytes that came off a radio.

| file | where it came from | what it holds (counted here) | what it proves |
| --- | --- | --- | --- |
| `wpa2-psk-linksys.cap` | `aircrack-ng/aircrack-ng`, `test/wpa2-psk-linksys.cap`, fetched 2026-12-14 from raw.githubusercontent.com | 499 frames, linktype 105 (802.11), 85 beacons, 6 probe responses, 4 association frames, 12 EAPOL frames = three complete M1/M2/M3/M4 rounds, RSN IE in every beacon, AKM PSK | the handshake reader counts a real four-way exchange, and the RSN reader reads a real WPA2-PSK beacon |
| `wpa.cap` | `aircrack-ng/aircrack-ng`, `test/wpa.cap`, fetched 2026-12-14 | 13 frames, linktype 119 (**Prism header**, 144 bytes in front of each frame), 1 beacon, exactly 4 EAPOL frames: M1, M2, M3, M4 | the handshake reader also works on the older Prism-header captures that aircrack-ng's own tests use |
| `wep_64_ptw_01.cap` | `aircrack-ng/aircrack-ng`, `test/wep_64_ptw_01.cap`, fetched 2026-12-14 | 5100 frames, linktype 105, 326464 bytes of a real 64-bit WEP capture | kept for the WEP path. Nothing reads it yet: the WEP IV count comes from airodump-ng's CSV, not from the capture, so this file proves nothing until something reads it |

The counts above were measured here with a small independent 802.11 reader
before the files were committed, not taken from the repository that hosts them.

## What these do not cover

- No WPA3/SAE beacon and no enterprise (RSN with an 802.1X AKM) beacon yet, so
  the SAE and enterprise branches of the RSN reader are still only exercised by
  hand-written bytes. That gap is stated in the README.
- No `.22000` file: none of these captures came with one, and producing one
  here would mean writing it ourselves, which is exactly what this suite is
  meant to avoid.
- The radio path: none of this says an adapter can capture anything. It says
  the code reads real captures correctly.
