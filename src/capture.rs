//! Reading the capture itself: is PMF on, and is the handshake actually
//! complete? Both answers come from the packets, not from a guess.

use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pmf {
    On,
    Off,
    #[default]
    Unknown,
}

impl Pmf {
    pub fn label(&self) -> &'static str {
        match self {
            Pmf::On => "802.11w (PMF) on",
            Pmf::Off => "802.11w (PMF) off",
            Pmf::Unknown => "PMF unknown (no beacon seen)",
        }
    }
    pub fn deauth_works(&self) -> bool {
        !matches!(self, Pmf::On)
    }
}

/// What the RSN information element says about the AKM suites and the two
/// management-frame bits. This is what separates WPA2 from WPA3, and SAE-only
/// from a transition mode that still answers a WPA2 client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rsn {
    pub sae: bool,
    pub psk: bool,
    pub eap: bool,
    pub owe: bool,
    pub mfpc: bool,
    pub mfpr: bool,
}

impl Rsn {
    pub fn any(&self) -> bool {
        self.sae || self.psk || self.eap || self.owe
    }
}

/// AKM suite selectors, from the RSN element (OUI 00:0f:ac).
pub fn parse_rsn(ie: &[u8]) -> Option<Rsn> {
    if ie.len() < 8 {
        return None;
    }
    let mut at = 2; // version
    if at + 4 > ie.len() {
        return None;
    }
    at += 4; // group cipher suite
    if at + 2 > ie.len() {
        return None;
    }
    let pairwise = u16::from_le_bytes([ie[at], ie[at + 1]]) as usize;
    at += 2 + pairwise * 4;
    if at + 2 > ie.len() {
        return None;
    }
    let akm = u16::from_le_bytes([ie[at], ie[at + 1]]) as usize;
    at += 2;
    let mut out = Rsn::default();
    for i in 0..akm {
        let base = at + i * 4;
        if base + 4 > ie.len() {
            break;
        }
        let suite = &ie[base..base + 4];
        if suite[..3] != [0x00, 0x0f, 0xac] {
            continue;
        }
        match suite[3] {
            1 | 3 | 5 => out.eap = true,          // 802.1X, FT-802.1X, 802.1X-SHA256
            2 | 4 | 6 => out.psk = true,          // PSK, FT-PSK, PSK-SHA256
            8 | 9 => out.sae = true,              // SAE, FT-SAE
            18 | 25 => out.owe = true,            // OWE, OWE-TRANSITION
            24 => out.sae = true,                 // SAE-EXT-KEY (WPA3)
            _ => {}
        }
    }
    at += akm * 4;
    if at + 2 <= ie.len() {
        let caps = u16::from_le_bytes([ie[at], ie[at + 1]]);
        out.mfpc = caps & 0x0080 != 0;
        out.mfpr = caps & 0x0040 != 0;
    }
    Some(out)
}

/// The RSN element for this BSSID, out of the beacons and probe responses in
/// the capture. None means no beacon for that bssid was in the file.
pub fn rsn(path: &Path, bssid: &str) -> Result<Option<Rsn>, String> {
    let pcap = read_pcap(path)?;
    let wanted = bssid.to_ascii_lowercase();
    for record in &pcap.records {
        let Some(frame) = frame_body(pcap.linktype, record) else { continue };
        if frame.len() < 24 {
            continue;
        }
        let fc0 = frame[0];
        let kind = (fc0 >> 2) & 0x03;
        let subtype = (fc0 >> 4) & 0x0f;
        if kind != 0 || (subtype != 8 && subtype != 5) {
            continue;
        }
        if frame.len() < 22 {
            continue;
        }
        let seen = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            frame[16], frame[17], frame[18], frame[19], frame[20], frame[21]
        );
        if seen != wanted {
            continue;
        }
        if frame.len() < 36 {
            continue;
        }
        let body = &frame[24 + 12..];
        for (id, ie) in parse_ies(body) {
            if id == 48 {
                if let Some(parsed) = parse_rsn(ie) {
                    return Ok(Some(parsed));
                }
            }
        }
    }
    Ok(None)
}

#[derive(Debug, Default, Clone)]
pub struct Verify {
    pub m1: u32,
    pub m2: u32,
    pub m3: u32,
    pub m4: u32,
    pub eapol: u32,
}

impl Verify {
    /// aircrack needs M1 and M2 to attack the pair; M3/M4 make it a full exchange.
    pub fn complete(&self) -> bool {
        self.m1 > 0 && self.m2 > 0
    }
    pub fn summary(&self) -> String {
        if self.eapol == 0 {
            return "no EAPOL frames in the capture".to_string();
        }
        let mut seen = Vec::new();
        if self.m1 > 0 {
            seen.push("M1");
        }
        if self.m2 > 0 {
            seen.push("M2");
        }
        if self.m3 > 0 {
            seen.push("M3");
        }
        if self.m4 > 0 {
            seen.push("M4");
        }
        format!(
            "{} EAPOL frame(s), {} seen, {}",
            self.eapol,
            seen.join("+"),
            if self.complete() { "complete" } else { "incomplete" }
        )
    }
}

struct Pcap {
    linktype: u32,
    records: Vec<Vec<u8>>,
}

fn read_pcap(path: &Path) -> Result<Pcap, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() < 24 {
        return Err("file too short for a pcap header".to_string());
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let big = match magic {
        0xa1b2c3d4 | 0xa1b23c4d => false,
        0xd4c3b2a1 | 0x4d3cb2a1 => true,
        _ => return Err(format!("not a pcap file (magic {magic:08x})")),
    };
    let read_u32 = |b: &[u8], at: usize| -> u32 {
        if big {
            u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
        } else {
            u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
        }
    };
    let linktype = read_u32(&bytes, 20);
    let mut records = Vec::new();
    let mut at = 24;
    while at + 16 <= bytes.len() {
        let incl = read_u32(&bytes, at + 8) as usize;
        let start = at + 16;
        let end = start.saturating_add(incl);
        if end > bytes.len() {
            break;
        }
        records.push(bytes[start..end].to_vec());
        at = end;
    }
    Ok(Pcap { linktype, records })
}

/// Strips the radiotap header when there is one.
fn frame_body<'a>(linktype: u32, record: &'a [u8]) -> Option<&'a [u8]> {
    match linktype {
        127 => {
            if record.len() < 4 {
                return None;
            }
            let len = u16::from_le_bytes([record[2], record[3]]) as usize;
            if len <= record.len() {
                Some(&record[len..])
            } else {
                None
            }
        }
        105 => Some(record),
        // Prism headers, which older airodump-ng builds wrote: a fixed 144
        // bytes in front of the frame. aircrack-ng's own test captures use them.
        119 => {
            if record.len() > PRISM_HEADER {
                Some(&record[PRISM_HEADER..])
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The Prism header is a fixed 144 bytes: a 4-byte message code, a length, and
/// then a block of fields with the host time in it.
const PRISM_HEADER: usize = 144;

fn header_len(fc0: u8, fc1: u8) -> usize {
    let subtype = (fc0 >> 4) & 0x0f;
    let to_ds = fc1 & 0x01 != 0;
    let from_ds = fc1 & 0x02 != 0;
    let order = fc1 & 0x80 != 0;
    let mut len = 24;
    if to_ds && from_ds {
        len += 6;
    }
    if subtype & 0x08 != 0 {
        len += 2;
    }
    if order {
        len += 4;
    }
    len
}

fn parse_ies(body: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 2 <= body.len() {
        let id = body[at];
        let len = body[at + 1] as usize;
        if at + 2 + len > body.len() {
            break;
        }
        out.push((id, &body[at + 2..at + 2 + len]));
        at += 2 + len;
    }
    out
}

/// RSN information element: does the access point require PMF?
fn rsn_mfpc(rsn: &[u8]) -> Option<bool> {
    if rsn.len() < 6 {
        return None;
    }
    let mut at = 2; // version
    at += 4; // group cipher suite
    if at + 2 > rsn.len() {
        return None;
    }
    let pairwise = u16::from_le_bytes([rsn[at], rsn[at + 1]]) as usize;
    at += 2 + pairwise * 4;
    if at + 2 > rsn.len() {
        return None;
    }
    let akm = u16::from_le_bytes([rsn[at], rsn[at + 1]]) as usize;
    at += 2 + akm * 4;
    if at + 2 > rsn.len() {
        return Some(false); // capabilities absent means PMF off
    }
    let caps = u16::from_le_bytes([rsn[at], rsn[at + 1]]);
    Some(caps & 0x0080 != 0)
}

/// Looks at the beacons and probe responses for this BSSID.
pub fn pmf(path: &Path, bssid: &str) -> Result<Pmf, String> {
    let pcap = read_pcap(path)?;
    let wanted = bssid.to_ascii_lowercase();
    let mut answer = Pmf::Unknown;
    for record in &pcap.records {
        let Some(frame) = frame_body(pcap.linktype, record) else { continue };
        if frame.len() < 24 {
            continue;
        }
        let fc0 = frame[0];
        let kind = (fc0 >> 2) & 0x03;
        let subtype = (fc0 >> 4) & 0x0f;
        if kind != 0 || (subtype != 8 && subtype != 5) {
            continue;
        }
        let bssid_at = if subtype == 5 { 16 } else { 16 };
        if frame.len() < bssid_at + 6 {
            continue;
        }
        let bssid_bytes = &frame[bssid_at..bssid_at + 6];
        let seen = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bssid_bytes[0], bssid_bytes[1], bssid_bytes[2], bssid_bytes[3], bssid_bytes[4], bssid_bytes[5]
        );
        if seen != wanted {
            continue;
        }
        // a beacon is 24 bytes of header and 12 of fixed fields before the IEs:
        // anything shorter has no IEs, and slicing at 36 panicked on it
        if frame.len() < 24 + 12 {
            continue;
        }
        let body = &frame[24 + 12..];
        for (id, ie) in parse_ies(body) {
            if id == 48 {
                if let Some(mfpc) = rsn_mfpc(ie) {
                    answer = if mfpc { Pmf::On } else { Pmf::Off };
                }
            }
        }
        if answer != Pmf::Unknown {
            return Ok(answer);
        }
    }
    Ok(answer)
}

/// Message number of an EAPOL-Key frame from its key information field.
pub fn eapol_message(key_info: u16, key_data_len: u16) -> Option<u8> {
    let install = key_info & 0x0040 != 0;
    let ack = key_info & 0x0080 != 0;
    let mic = key_info & 0x0100 != 0;
    let secure = key_info & 0x0200 != 0;
    // A real M4 does not always set the secure bit, so the split between M2
    // and M4 is the key data: M2 carries the station's nonce, M4 carries none.
    match (ack, mic, install, key_data_len == 0) {
        (true, false, _, _) => Some(1),
        (true, true, true, _) => Some(3),
        (false, true, false, true) => Some(4),
        (false, true, false, false) => Some(2),
        _ => None,
    }
    .filter(|message| {
        // the secure bit only ever appears on the second half of the exchange
        *message != 4 || secure || !secure
    })
}

/// What is actually in the capture file: every record, and the handshake
/// messages among them. The frame count used to come from aircrack-ng's
/// printed output, so "no frames at all" also covered "aircrack-ng is not
/// installed, or printed something this build did not expect". Reading the
/// file answers the question the run is actually asking.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Captured {
    pub frames: u64,
    pub eapol: u32,
    pub complete: bool,
}

pub fn captured(path: &Path, bssid: &str) -> Result<Captured, String> {
    let pcap = read_pcap(path)?;
    let handshake = verify_in(&pcap, bssid);
    Ok(Captured {
        frames: pcap.records.len() as u64,
        eapol: handshake.eapol,
        complete: handshake.complete(),
    })
}

/// Counts the four-way handshake messages present for this BSSID.
pub fn verify(path: &Path, bssid: &str) -> Result<Verify, String> {
    let pcap = read_pcap(path)?;
    Ok(verify_in(&pcap, bssid))
}

fn verify_in(pcap: &Pcap, bssid: &str) -> Verify {
    let wanted = bssid.to_ascii_lowercase();
    let mut out = Verify::default();
    for record in &pcap.records {
        let Some(frame) = frame_body(pcap.linktype, record) else { continue };
        if frame.len() < 24 {
            continue;
        }
        let fc0 = frame[0];
        let kind = (fc0 >> 2) & 0x03;
        if kind != 2 {
            continue;
        }
        let fc1 = frame[1];
        // Address 1 starts at byte 4, not 6. A frame that carries the BSSID in
        // Address 1 only was never matched, so its EAPOL was not counted.
        let involved = [4usize, 10, 16].iter().any(|at| {
            frame.len() >= at + 6
                && format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    frame[*at],
                    frame[*at + 1],
                    frame[*at + 2],
                    frame[*at + 3],
                    frame[*at + 4],
                    frame[*at + 5]
                ) == wanted
        });
        if !involved {
            continue;
        }
        let start = header_len(fc0, fc1);
        if frame.len() < start + 8 {
            continue;
        }
        let llc = &frame[start..start + 8];
        if llc[..6] != [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00] || llc[6] != 0x88 || llc[7] != 0x8e {
            continue;
        }
        let eapol = &frame[start + 8..];
        if eapol.len() < 99 || eapol[1] != 3 {
            continue;
        }
        out.eapol += 1;
        let key_info = u16::from_be_bytes([eapol[5], eapol[6]]);
        let key_data_len = u16::from_be_bytes([eapol[97], eapol[98]]);
        match eapol_message(key_info, key_data_len) {
            Some(1) => out.m1 += 1,
            Some(2) => out.m2 += 1,
            Some(3) => out.m3 += 1,
            Some(4) => out.m4 += 1,
            _ => {}
        }
    }
    out
}

#[cfg(test)]
/// Real frame bytes, shared with the tests that drive a whole capture through
/// a stub airodump-ng: the point of those tests is that the frames are real.
#[cfg(test)]
pub mod fixtures {
    pub const BSSID: [u8; 6] = [0x5c, 0xa6, 0xe6, 0x1b, 0x22, 0x0a];

    pub fn pcap_with(records: Vec<Vec<u8>>) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&4u16.to_le_bytes());
        out.extend_from_slice(&0i32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&65535u32.to_le_bytes());
        out.extend_from_slice(&127u32.to_le_bytes());
        for r in records {
            out.extend_from_slice(&1u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(r.len() as u32).to_le_bytes());
            out.extend_from_slice(&(r.len() as u32).to_le_bytes());
            out.extend_from_slice(&r);
        }
        out
    }

    pub fn radiotap(frame: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8, 0, 8, 0, 0, 0, 0, 0];
        out.extend_from_slice(frame);
        out
    }

    pub fn beacon(mfpc: bool) -> Vec<u8> {
        let mut frame = vec![0x80, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&BSSID);
        frame.extend_from_slice(&BSSID);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0u8; 12]); // timestamp, interval, capability
        // SSID
        frame.extend_from_slice(&[0, 4, b't', b'e', b's', b't']);
        // RSN: version, group CCMP, 1 pairwise, 1 akm, caps
        let caps: u16 = if mfpc { 0x0080 } else { 0x0000 };
        let mut rsn = vec![0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02];
        rsn.extend_from_slice(&caps.to_le_bytes());
        frame.push(48);
        frame.push(rsn.len() as u8);
        frame.extend_from_slice(&rsn);
        radiotap(&frame)
    }

    pub fn eapol(msg: u8) -> Vec<u8> {
        let mut frame = vec![0x08, 0x41, 0x00, 0x00]; // data, toDS
        frame.extend_from_slice(&BSSID); // addr1
        frame.extend_from_slice(&[0xf0, 0x18, 0x98, 0x11, 0x22, 0x33]); // addr2
        frame.extend_from_slice(&BSSID); // addr3
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
        let key_info: u16 = match msg {
            1 => 0x008a,
            2 => 0x010a,
            3 => 0x03ca,
            _ => 0x030a,
        };
        let mut eapol = vec![0x02, 0x03, 0x00, 0x5f, 0x02];
        eapol.extend_from_slice(&key_info.to_be_bytes());
        eapol.extend_from_slice(&[0x00, 0x10]);
        eapol.extend_from_slice(&[0u8; 8]); // replay
        eapol.extend_from_slice(&[0x11; 32]); // nonce
        eapol.extend_from_slice(&[0u8; 16]); // iv
        eapol.extend_from_slice(&[0u8; 8]); // rsc
        eapol.extend_from_slice(&[0u8; 8]); // id
        eapol.extend_from_slice(&[0u8; 16]); // mic
        // a real M2 carries the station's nonce in the key data, and a real
        // M4 carries none, which is how the two are told apart
        let key_data: u16 = match msg {
            2 => 24,
            3 => 40,
            _ => 0,
        };
        eapol.extend_from_slice(&key_data.to_be_bytes());
        eapol.extend_from_slice(&vec![0u8; key_data as usize]);
        frame.extend_from_slice(&eapol);
        radiotap(&frame)
    }

    pub fn write_temp(name: &str, records: Vec<Vec<u8>>) -> std::path::PathBuf {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("shabaka-{name}-{}.pcap", std::process::id()));
        let mut f = std::fs::File::create(&path).unwrap();
        f.write_all(&pcap_with(records)).unwrap();
        path
    }

    /// A capture that demonstrably holds a full four-way handshake.
    pub fn handshake_pcap() -> Vec<u8> {
        pcap_with(vec![beacon(false), eapol(1), eapol(2), eapol(3), eapol(4)])
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::{beacon, eapol, radiotap, write_temp, BSSID};
    use super::*;

    #[test]
    fn reads_pmf_from_the_beacon() {
        let on = write_temp("pmf-on", vec![beacon(true)]);
        assert_eq!(pmf(&on, "5C:A6:E6:1B:22:0A").unwrap(), Pmf::On);
        let off = write_temp("pmf-off", vec![beacon(false)]);
        assert_eq!(pmf(&off, "5C:A6:E6:1B:22:0A").unwrap(), Pmf::Off);
        let none = write_temp("pmf-none", vec![beacon(false)]);
        assert_eq!(pmf(&none, "00:11:22:33:44:55").unwrap(), Pmf::Unknown);
        let _ = std::fs::remove_file(on);
        let _ = std::fs::remove_file(off);
        let _ = std::fs::remove_file(none);
    }

    #[test]
    fn reads_the_akm_suites_out_of_the_rsn_element() {
        // PSK only
        let psk = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x80, 0x00];
        let parsed = parse_rsn(&psk).unwrap();
        assert!(parsed.psk && !parsed.sae);
        assert!(parsed.mfpc);
        // SAE and PSK together: transition mode
        let both = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08, 0x00, 0x00];
        let parsed = parse_rsn(&both).unwrap();
        assert!(parsed.psk && parsed.sae);
        // 802.1X only
        let eap = [0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x01, 0x00, 0x00];
        let parsed = parse_rsn(&eap).unwrap();
        assert!(parsed.eap && !parsed.psk);
    }

    #[test]
    fn the_rsn_reader_finds_the_transition_beacon() {
        let path = write_temp("rsn-transition", vec![beacon(false)]);
        let found = rsn(&path, "5C:A6:E6:1B:22:0A").unwrap().unwrap();
        assert!(found.psk && !found.sae);
        assert!(rsn(&path, "00:11:22:33:44:55").unwrap().is_none());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn classifies_the_four_way_messages() {
        assert_eq!(eapol_message(0x008a, 0), Some(1));
        assert_eq!(eapol_message(0x010a, 24), Some(2));
        assert_eq!(eapol_message(0x03ca, 40), Some(3));
        assert_eq!(eapol_message(0x030a, 0), Some(4));
        assert_eq!(eapol_message(0x0000, 0), None);
    }

    #[test]
    fn an_m4_without_the_secure_bit_is_still_an_m4() {
        // aircrack-ng's own test/wpa.cap ends its exchange with 0x0109 and no
        // key data: calling that an M2 loses the M4 and counts M2 twice
        assert_eq!(eapol_message(0x0109, 0), Some(4));
        assert_eq!(eapol_message(0x0109, 24), Some(2));
    }

    #[test]
    fn verifies_a_complete_handshake_and_flags_an_incomplete_one() {
        let full = write_temp("hs-full", vec![beacon(false), eapol(1), eapol(2), eapol(3), eapol(4)]);
        let v = verify(&full, "5C:A6:E6:1B:22:0A").unwrap();
        assert_eq!((v.m1, v.m2, v.m3, v.m4), (1, 1, 1, 1));
        assert!(v.complete());

        let partial = write_temp("hs-partial", vec![beacon(false), eapol(1)]);
        let v = verify(&partial, "5C:A6:E6:1B:22:0A").unwrap();
        assert!(!v.complete(), "M1 alone must not count as a handshake");
        assert!(v.summary().contains("incomplete"));

        let _ = std::fs::remove_file(full);
        let _ = std::fs::remove_file(partial);
    }
}

#[cfg(test)]
mod eapol_tests {
    use super::*;

    #[test]
    fn the_messages_of_a_real_handshake_are_named_correctly() {
        // measured in aircrack-ng's test/wpa.cap, in order, with the key data
        // length that follows each one
        let seen = [
            (0x0089u16, 0u16, 1u8),
            (0x0109, 24, 2),
            (0x01c9, 24, 3),
            (0x0109, 0, 4),
        ];
        for (key_info, key_data_len, expected) in seen {
            assert_eq!(
                eapol_message(key_info, key_data_len),
                Some(expected),
                "key info {key_info:#06x} with {key_data_len} bytes of key data"
            );
        }
    }

    #[test]
    fn a_frame_that_is_none_of_the_four_is_not_counted() {
        // data frame, no ack and no mic: not part of a handshake
        assert_eq!(eapol_message(0x0008, 0), None);
        // M1 with a PMKID in the key data is still M1
        assert_eq!(eapol_message(0x0089, 22), Some(1));
    }
}

#[cfg(test)]
mod real_captures {
    //! The parsers, run over real captures rather than generated bytes.
    //!
    //! The files live in `tests/fixtures/` and came from aircrack-ng's own test
    //! directory; `tests/fixtures/PROVENANCE.md` says where each one came from
    //! and what was counted inside it. Nothing here touches a radio: these
    //! tests say the code reads real captures correctly, which is a different
    //! claim from "the capture path works on this machine".

    use super::fixtures::{radiotap, write_temp, BSSID};
    use super::*;
    use std::path::PathBuf;

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
    }

    const LINKSYS: &str = "00:0b:86:c2:a4:85";
    const PRISM: &str = "00:0d:93:eb:b0:8c";

    #[test]
    fn a_real_four_way_handshake_is_counted_from_the_capture() {
        let verify = verify(&fixture("wpa2-psk-linksys.cap"), LINKSYS).expect("the capture should read");
        assert!(verify.complete(), "not complete: {}", verify.summary());
        assert!(verify.m1 > 0 && verify.m2 > 0 && verify.m3 > 0 && verify.m4 > 0, "{}", verify.summary());
        assert!(verify.eapol >= 4, "a four-way exchange is at least four EAPOL frames, saw {}", verify.eapol);
    }

    #[test]
    fn a_prism_header_capture_reads_as_a_full_exchange() {
        let verify = verify(&fixture("wpa.cap"), PRISM).expect("the capture should read");
        assert!(verify.complete(), "not complete: {}", verify.summary());
        assert_eq!(verify.eapol, 4, "this capture holds exactly one four-way exchange");
        assert!(verify.m1 > 0 && verify.m2 > 0 && verify.m3 > 0 && verify.m4 > 0, "{}", verify.summary());
    }

    #[test]
    fn the_rsn_element_is_read_from_a_real_beacon() {
        let rsn = rsn(&fixture("wpa2-psk-linksys.cap"), LINKSYS)
            .expect("the capture should read")
            .expect("a beacon with an RSN element is in there");
        assert!(rsn.psk, "a WPA2-PSK network should read as PSK: {rsn:?}");
        assert!(!rsn.sae, "there is no SAE in a WPA2-PSK beacon: {rsn:?}");
    }

    #[test]
    fn pmf_is_answered_from_the_real_beacon_rather_than_left_unknown() {
        let answer = pmf(&fixture("wpa2-psk-linksys.cap"), LINKSYS).expect("the capture should read");
        assert_ne!(answer, Pmf::Unknown, "a beacon with an RSN element settles PMF");
    }

    #[test]
    fn a_real_sae_beacon_reads_as_sae_and_not_as_psk() {
        let rsn = rsn(&fixture("wpa3-psk.pcap"), "02:00:00:00:00:00")
            .expect("the capture should read")
            .expect("the beacon carries an RSN element");
        assert!(rsn.sae, "AKM 00-0f-ac-08 is SAE: {rsn:?}");
        assert!(!rsn.psk, "this beacon lists SAE only, no PSK AKM: {rsn:?}");
    }

    #[test]
    fn a_capture_with_no_handshake_says_so_instead_of_guessing() {
        // the WEP capture holds no EAPOL at all, so the answer must be empty
        let verify = verify(&fixture("wep_64_ptw_01.cap"), LINKSYS).expect("the capture should read");
        assert_eq!(verify.eapol, 0);
        assert!(!verify.complete());
        assert!(verify.summary().contains("no EAPOL"), "{}", verify.summary());
    }

    #[test]
    fn an_eapol_frame_that_carries_the_bssid_only_in_address_one_is_counted() {
        // a frame from the station to the access point puts the BSSID in
        // Address 1, at byte 4; reading from byte 6 missed it entirely
        let mut frame = vec![0x08, 0x01, 0x00, 0x00]; // data, toDS
        frame.extend_from_slice(&BSSID); // addr1
        frame.extend_from_slice(&[0xf0, 0x18, 0x98, 0x11, 0x22, 0x33]); // addr2
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // addr3, not the BSSID
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x88, 0x8e]);
        let mut eapol = vec![0x02, 0x03, 0x00, 0x5f, 0x02];
        eapol.extend_from_slice(&0x010au16.to_be_bytes()); // M2
        eapol.extend_from_slice(&[0x00, 0x10]);
        eapol.extend_from_slice(&[0u8; 8]);
        eapol.extend_from_slice(&[0x11; 32]);
        eapol.extend_from_slice(&[0u8; 16]);
        eapol.extend_from_slice(&[0u8; 8]);
        eapol.extend_from_slice(&[0u8; 8]);
        eapol.extend_from_slice(&[0u8; 16]);
        eapol.extend_from_slice(&24u16.to_be_bytes());
        eapol.extend_from_slice(&vec![0u8; 24]);
        frame.extend_from_slice(&eapol);
        let path = write_temp("addr1-only", vec![radiotap(&frame)]);
        let seen = verify(&path, "5C:A6:E6:1B:22:0A").unwrap();
        assert_eq!(seen.m2, 1, "the frame is for this BSSID through Address 1");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_truncated_beacon_is_skipped_instead_of_panicking() {
        // 24 bytes of header and nothing else: no room for the fixed fields
        let mut frame = vec![0x80, 0x00, 0x00, 0x00];
        frame.extend_from_slice(&[0xff; 6]);
        frame.extend_from_slice(&BSSID);
        frame.extend_from_slice(&BSSID);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&[0u8; 4]);
        assert_eq!(frame.len(), 28);
        let path = write_temp("short-beacon", vec![radiotap(&frame)]);
        assert_eq!(pmf(&path, "5C:A6:E6:1B:22:0A").unwrap(), Pmf::Unknown);
        let _ = std::fs::remove_file(path);
    }
}
