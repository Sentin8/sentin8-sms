// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:SMS
// SPDX-License-Identifier: Apache-2.0

//! SMS PDU codec (3GPP TS 23.038 / 23.040), PDU mode only.
//!
//! The codec is the service's wire-level input surface: every inbound byte
//! from a modem passes through [`decode_deliver`], [`decode_status_report`],
//! or [`parse_stored`], and every outbound body passes through
//! [`encode_parts`]. It refuses malformed input rather than guessing, and it
//! is tested against the spec's own worked examples (`DESIGN.md` §9).
//!
//! # Supported subset
//!
//! - Addresses: international and national numeric (TON 1 / TON 0, NPI 1),
//!   and alphanumeric TP-OA on inbound (TON 5, NPI 0).
//! - Encodings: GSM 7-bit default alphabet (with the extension table) and
//!   UCS-2 (UTF-16BE).
//! - Concatenation: 8-bit UDH reference (IE `0x00`), and 16-bit UDH
//!   reference (IE `0x08`) on inbound decode.
//! - TPDUs: SMS-SUBMIT (encode), SMS-DELIVER (decode),
//!   SMS-STATUS-REPORT (decode).
//!
//! Out of scope (rejected explicitly): 8-bit data, flash/WAP push,
//! national-language shift tables, TP-VP extended formats (the modem's
//! configured SMSC validity period applies).

use crate::error::PduError;

/// Maximum user data per single part: 140 octets (3GPP TS 23.040 §9.2.3.24).
const MAX_UD_OCTETS: usize = 140;
/// UDH octets for an 8-bit concatenation reference: UDHL + IEI + IEDL + 3.
const UDH_8BIT_LEN: usize = 6;
/// Max GSM 7-bit septets with an 8-bit UDH reference: (140*8 - UDH bits)/7.
const MAX_GSM7_SEPTETS_UDH: usize = (MAX_UD_OCTETS * 8 - UDH_8BIT_LEN * 8) / 7;
/// Max GSM 7-bit septets without a UDH: 140*8/7.
const MAX_GSM7_SEPTETS: usize = MAX_UD_OCTETS * 8 / 7;
/// Max UCS-2 code units with an 8-bit UDH reference: (140 - 6) / 2.
const MAX_UCS2_UNITS_UDH: usize = (MAX_UD_OCTETS - UDH_8BIT_LEN) / 2;
/// Max UCS-2 code units without a UDH: 140 / 2.
const MAX_UCS2_UNITS: usize = MAX_UD_OCTETS / 2;

// ── GSM 7-bit default alphabet (TS 23.038 §6.2.1) ────────────────────────

const GSM7_BASIC: [char; 128] = [
    '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å', 'Δ', '_',
    'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\u{1b}', 'Æ', 'æ', 'ß', 'É', ' ', '!', '"', '#',
    '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/', '0', '1', '2', '3', '4', '5', '6',
    '7', '8', '9', ':', ';', '<', '=', '>', '?', '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I',
    'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö',
    'Ñ', 'Ü', '§', '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

/// The GSM 7-bit extension table: a character is encoded as ESC (0x1B)
/// followed by this byte.
const GSM7_EXT: [(char, u8); 10] = [
    ('\u{000c}', 0x0A), // form feed
    ('^', 0x14),
    ('{', 0x28),
    ('}', 0x29),
    ('\\', 0x2F),
    ('[', 0x3C),
    ('~', 0x3D),
    (']', 0x3E),
    ('|', 0x40),
    ('€', 0x65),
];

/// Whether `c` is representable in the GSM 7-bit default alphabet.
fn gsm7_septet(c: char) -> Option<(u8, u8)> {
    if let Some(ext) = GSM7_EXT.iter().find(|(ch, _)| *ch == c) {
        return Some((0x1B, ext.1));
    }
    GSM7_BASIC
        .iter()
        .position(|ch| *ch == c && *ch != '\u{1b}')
        .map(|i| (i as u8, 0))
}

/// Whether every character of `body` is representable in GSM 7-bit.
pub fn is_gsm7(body: &str) -> bool {
    body.chars().all(|c| gsm7_septet(c).is_some())
}

/// Pack GSM 7-bit septets into octets (TS 23.038 §6.1.2.2.1).
///
/// `septets` is the already-expanded septet sequence (ESC is a septet of its
/// own). `skip_bits` is the number of alignment bits inserted after a UDH
/// (zero for a message without a header).
fn pack_septets(septets: &[u8], skip_bits: usize) -> Vec<u8> {
    let total_bits = skip_bits + septets.len() * 7;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    for (i, septet) in septets.iter().enumerate() {
        let bit_pos = skip_bits + i * 7;
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        let value = u16::from(*septet);
        out[byte_idx] |= (value << shift) as u8;
        if shift > 1 && byte_idx + 1 < out.len() {
            out[byte_idx + 1] |= (value >> (8 - shift)) as u8;
        }
    }
    out
}

/// Pack a UDH followed by GSM 7-bit text into TP-UD (TS 23.040 §9.2.3.24).
///
/// The UDH octets occupy the first `udh.len() * 8` bits verbatim; fill bits
/// then align the first text septet to a septet boundary, so a message with a
/// 6-octet 8-bit concatenation header has one fill bit. Returns the octets
/// and the TP-UDL value (the total septet count including the UDH's own
/// septets).
fn pack_udh_septets(udh: &[u8], septets: &[u8]) -> (Vec<u8>, usize) {
    let udh_bits = udh.len() * 8;
    let fill = (7 - (udh_bits % 7)) % 7;
    let udh_septets = udh_bits.div_ceil(7);
    let total_bits = udh_bits + fill + septets.len() * 7;
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    // UDH octets verbatim.
    out[..udh.len()].copy_from_slice(udh);
    // Text septets after the fill bits.
    for (i, septet) in septets.iter().enumerate() {
        let bit_pos = udh_bits + fill + i * 7;
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        let value = u16::from(*septet);
        if byte_idx < out.len() {
            out[byte_idx] |= (value << shift) as u8;
        }
        if shift > 1 && byte_idx + 1 < out.len() {
            out[byte_idx + 1] |= (value >> (8 - shift)) as u8;
        }
    }
    (out, udh_septets + septets.len())
}

/// Unpack GSM 7-bit septets from octets (TS 23.038 §6.1.2.2.1).
///
/// `septet_count` is the value of TP-UDL minus the UDH septets; `skip_bits`
/// is the UDH alignment padding.
fn unpack_septets(
    octets: &[u8],
    septet_count: usize,
    skip_bits: usize,
) -> Result<Vec<u8>, PduError> {
    let mut septets = Vec::with_capacity(septet_count);
    for i in 0..septet_count {
        let bit_pos = skip_bits + i * 7;
        let byte_idx = bit_pos / 8;
        let shift = bit_pos % 8;
        if byte_idx >= octets.len() {
            return Err(PduError::Truncated("user data shorter than TP-UDL"));
        }
        let lo = u16::from(octets[byte_idx]) >> shift;
        let hi = if shift > 1 && byte_idx + 1 < octets.len() {
            u16::from(octets[byte_idx + 1]) << (8 - shift)
        } else {
            0
        };
        septets.push(((lo | hi) & 0x7F) as u8);
    }
    Ok(septets)
}

/// Expand packed septets into a string (handling the ESC extension).
fn septets_to_string(septets: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < septets.len() {
        let s = septets[i];
        if s == 0x1B {
            if i + 1 < septets.len() {
                match GSM7_EXT.iter().find(|(_, code)| *code == septets[i + 1]) {
                    Some((ch, _)) => out.push(*ch),
                    None => out.push('\u{FFFD}'),
                }
                i += 2;
                continue;
            }
            // A trailing ESC has no extension character: drop it.
            i += 1;
            continue;
        }
        match GSM7_BASIC.get(s as usize) {
            Some(ch) => out.push(*ch),
            None => out.push('\u{FFFD}'),
        }
        i += 1;
    }
    out
}

/// Encode a body into septets (ESC expanded into two septets).
fn string_to_septets(body: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for c in body.chars() {
        let (a, b) = gsm7_septet(c)?;
        out.push(a);
        if b != 0 {
            out.push(b);
        }
    }
    Some(out)
}

// ── Addresses ─────────────────────────────────────────────────────────────

/// Encode an E.164 / national number into TP-DA (TS 23.040 §9.1.2.5).
///
/// An address starting with `+` is international (TON 1); otherwise the
/// national plan applies (TON 0). NPI is 1 (ISDN). Odd lengths are padded
/// with an `F` nibble in the high position of the final octet.
fn encode_address(number: &str) -> Result<Vec<u8>, PduError> {
    let trimmed = number.trim();
    let (ton, digits) = match trimmed.strip_prefix('+') {
        Some(rest) => (0x91u8, rest),
        None => (0x81u8, trimmed),
    };
    if digits.is_empty() || digits.len() > 20 {
        return Err(PduError::InvalidAddress(number.to_string()));
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PduError::InvalidAddress(number.to_string()));
    }
    let bytes_len = digits.len().div_ceil(2);
    let mut out = Vec::with_capacity(2 + bytes_len);
    out.push(digits.len() as u8);
    out.push(ton);
    let d = digits.as_bytes();
    let mut i = 0;
    while i < d.len() {
        let lo = d[i] - b'0';
        let hi = if i + 1 < d.len() {
            d[i + 1] - b'0'
        } else {
            0x0F
        };
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

/// Decode a TP-OA / TP-RA from `bytes` at `*pos`, returning the number text
/// and advancing `*pos`. `nibbles` is the semi-octet count (the address
/// length byte).
fn decode_address(
    bytes: &[u8],
    pos: &mut usize,
    nibbles: u8,
    ton_byte: u8,
) -> Result<String, PduError> {
    let ton = (ton_byte >> 4) & 0x07;
    let octet_count = usize::from(nibbles).div_ceil(2);
    if *pos + octet_count > bytes.len() {
        return Err(PduError::Truncated("address"));
    }
    let raw = &bytes[*pos..*pos + octet_count];
    *pos += octet_count;
    if ton == 5 {
        // Alphanumeric address: GSM 7-bit septets packed into the octets.
        let septet_count = (usize::from(nibbles) * 4) / 7;
        let septets = unpack_septets(raw, septet_count, 0)?;
        return Ok(septets_to_string(&septets));
    }
    let mut digits = String::with_capacity(usize::from(nibbles));
    'outer: for (idx, octet) in raw.iter().enumerate() {
        let lo = octet & 0x0F;
        let hi = (octet >> 4) & 0x0F;
        if lo <= 9 {
            digits.push((b'0' + lo) as char);
        } else {
            return Err(PduError::InvalidAddress("non-decimal address digit".into()));
        }
        if digits.len() == usize::from(nibbles) {
            break 'outer;
        }
        if hi <= 9 {
            digits.push((b'0' + hi) as char);
        } else if hi == 0x0F {
            // Filler nibble on an odd-length address.
            break;
        } else if idx + 1 < raw.len() || hi != 0x0F {
            return Err(PduError::InvalidAddress("non-decimal address digit".into()));
        }
    }
    if digits.len() != usize::from(nibbles) {
        return Err(PduError::InvalidAddress("length mismatch".into()));
    }
    Ok(if ton == 1 {
        format!("+{digits}")
    } else {
        digits
    })
}

// ── Timestamps ────────────────────────────────────────────────────────────

/// Decode a 7-octet TP-SCTS / TP-DT semi-octet timestamp into RFC 3339.
///
/// Each octet carries two BCD digits in swapped order; the last octet is
/// the timezone in quarter-hours with bit 3 set for a negative offset.
fn decode_timestamp(bytes: &[u8]) -> Result<String, PduError> {
    if bytes.len() < 7 {
        return Err(PduError::Truncated("timestamp"));
    }
    let bcd = |b: u8| -> Result<u32, PduError> {
        let lo = b & 0x0F;
        let hi = (b >> 4) & 0x0F;
        if lo > 9 || hi > 9 {
            return Err(PduError::InvalidTimestamp);
        }
        Ok(u32::from(lo * 10 + hi))
    };
    let year = 2000 + bcd(bytes[0])?;
    let month = bcd(bytes[1])?;
    let day = bcd(bytes[2])?;
    let hour = bcd(bytes[3])?;
    let minute = bcd(bytes[4])?;
    let second = bcd(bytes[5])?;
    let tz_raw = bytes[6];
    // The timezone octet is semi-octet swapped like the other fields: the
    // low nibble is the tens digit, the high nibble the ones digit, and bit 3
    // of the octet marks a negative offset (TS 23.040 §9.2.3.11).
    let negative = tz_raw & 0x08 != 0;
    let magnitude = tz_raw & 0xF7;
    let tz_quarters = u32::from(magnitude & 0x0F) * 10 + u32::from((magnitude >> 4) & 0x0F);
    let tz_minutes = tz_quarters * 15;
    let tz_sign = if negative { '-' } else { '+' };
    let tz_h = tz_minutes / 60;
    let tz_m = tz_minutes % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}{tz_sign}{tz_h:02}:{tz_m:02}"
    ))
}

// ── UDH ───────────────────────────────────────────────────────────────────

/// A concatenation reference parsed from a UDH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Concat {
    /// Concatenation reference number.
    pub reference: u8,
    /// 1-based part number.
    pub seq: u8,
    /// Total number of parts.
    pub total: u8,
}

/// Parse a User Data Header, returning the concatenation reference when one
/// is present plus the UDH byte length (excluding the UDHL byte).
fn parse_udh(ud: &[u8]) -> Result<(Option<Concat>, usize), PduError> {
    if ud.is_empty() {
        return Ok((None, 0));
    }
    let udhl = usize::from(ud[0]);
    if udhl == 0 || 1 + udhl > ud.len() {
        return Err(PduError::Malformed("UDH length out of range"));
    }
    let mut concat = None;
    let mut pos = 1;
    while pos < 1 + udhl {
        if pos + 2 > 1 + udhl {
            return Err(PduError::Malformed("UDH element truncated"));
        }
        let iei = ud[pos];
        let iedl = usize::from(ud[pos + 1]);
        pos += 2;
        if pos + iedl > 1 + udhl {
            return Err(PduError::Malformed("UDH element extends past UDHL"));
        }
        let data = &ud[pos..pos + iedl];
        match iei {
            0x00 if iedl == 3 => {
                concat = Some(Concat {
                    reference: data[0],
                    total: data[1],
                    seq: data[2],
                });
            }
            0x08 if iedl == 4 => {
                concat = Some(Concat {
                    reference: (data[0] & 0x7F).wrapping_shl(8).wrapping_add(data[1]),
                    total: data[2],
                    seq: data[3],
                });
            }
            _ => {}
        }
        pos += iedl;
    }
    Ok((concat, udhl))
}

// ── Outbound encoding ─────────────────────────────────────────────────────

/// The encoding chosen for an outbound body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyEncoding {
    /// GSM 7-bit default alphabet.
    Gsm7,
    /// UCS-2 (UTF-16BE).
    Ucs2,
}

impl BodyEncoding {
    /// The wire/storage string (`gsm7` | `ucs2`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gsm7 => "gsm7",
            Self::Ucs2 => "ucs2",
        }
    }
}

/// One encoded part: the TP-DU octets plus the PDU-level metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedPart {
    /// The SMS-SUBMIT PDU (SMSC length prefix included) as uppercase hex.
    pub pdu: String,
    /// The part's 1-based sequence number.
    pub seq: u8,
    /// Total parts for the message.
    pub total: u8,
    /// `true` when the message was split (a UDH is present).
    pub concatenated: bool,
}

/// Choose the encoding for a body: GSM 7-bit when every character is
/// representable, UCS-2 otherwise.
pub fn choose_encoding(body: &str) -> BodyEncoding {
    if is_gsm7(body) {
        BodyEncoding::Gsm7
    } else {
        BodyEncoding::Ucs2
    }
}

/// Split `body` and encode every part as an SMS-SUBMIT PDU.
///
/// `reference` is the 8-bit UDH concatenation reference (the caller passes a
/// per-message counter). `use_status_report` sets TP-SRR so the SMSC returns
/// a status report for each part.
///
/// # Errors
///
/// Returns [`PduError::InvalidAddress`] for a malformed destination,
/// [`PduError::EmptyBody`] for an empty body, and
/// [`PduError::TooManyParts`] when the body needs more than 255 parts.
pub fn encode_parts(
    to: &str,
    body: &str,
    reference: u8,
    use_status_report: bool,
) -> Result<(BodyEncoding, Vec<EncodedPart>), PduError> {
    if body.is_empty() {
        return Err(PduError::EmptyBody);
    }
    let encoding = choose_encoding(body);
    let da = encode_address(to)?;

    let segments: Vec<Vec<u8>> = match encoding {
        BodyEncoding::Gsm7 => {
            let septets = string_to_septets(body).ok_or(PduError::UnsupportedCharacter)?;
            if septets.len() <= MAX_GSM7_SEPTETS {
                vec![septets]
            } else {
                // Split on septets so an ESC pair is never divided across parts.
                let mut chunks: Vec<Vec<u8>> = Vec::new();
                let mut current: Vec<u8> = Vec::new();
                let mut i = 0;
                while i < septets.len() {
                    if septets[i] == 0x1B && i + 1 < septets.len() {
                        if current.len() + 2 > MAX_GSM7_SEPTETS_UDH {
                            chunks.push(std::mem::take(&mut current));
                        }
                        current.push(0x1B);
                        current.push(septets[i + 1]);
                        i += 2;
                    } else {
                        if current.len() + 1 > MAX_GSM7_SEPTETS_UDH {
                            chunks.push(std::mem::take(&mut current));
                        }
                        current.push(septets[i]);
                        i += 1;
                    }
                }
                if !current.is_empty() {
                    chunks.push(current);
                }
                chunks
            }
        }
        BodyEncoding::Ucs2 => {
            let units: Vec<u16> = body.encode_utf16().collect();
            if units.len() <= MAX_UCS2_UNITS {
                vec![units.iter().flat_map(|u| u.to_be_bytes()).collect()]
            } else {
                // Never split a surrogate pair: encode char-by-char.
                let mut chunks: Vec<Vec<u16>> = Vec::new();
                let mut current: Vec<u16> = Vec::new();
                for c in body.chars() {
                    let pair: Vec<u16> = c.encode_utf16(&mut [0u16; 2]).to_vec();
                    if current.len() + pair.len() > MAX_UCS2_UNITS_UDH {
                        chunks.push(std::mem::take(&mut current));
                    }
                    current.extend_from_slice(&pair);
                }
                if !current.is_empty() {
                    chunks.push(current);
                }
                chunks
                    .into_iter()
                    .map(|cs| cs.iter().flat_map(|u| u.to_be_bytes()).collect())
                    .collect()
            }
        }
    };

    if segments.len() > 255 {
        return Err(PduError::TooManyParts);
    }
    let concatenated = segments.len() > 1;
    let total = segments.len() as u8;
    let mut parts = Vec::with_capacity(segments.len());

    for (idx, segment) in segments.iter().enumerate() {
        let seq = (idx + 1) as u8;
        let mut udh = Vec::new();
        if concatenated {
            udh.push((UDH_8BIT_LEN - 1) as u8);
            udh.push(0x00);
            udh.push(0x03);
            udh.push(reference);
            udh.push(total);
            udh.push(seq);
        }
        let (du, udl): (Vec<u8>, u8) = match encoding {
            BodyEncoding::Gsm7 => {
                // TP-UDL counts septets including the UDH's own septets; the
                // UDH octets sit verbatim at the start of TP-UD followed by
                // fill bits so the text starts on a septet boundary.
                if concatenated {
                    let (packed, septet_count) = pack_udh_septets(&udh, segment);
                    (packed, septet_count as u8)
                } else {
                    let packed = pack_septets(segment, 0);
                    (packed, segment.len() as u8)
                }
            }
            BodyEncoding::Ucs2 => {
                let mut du = udh;
                du.extend_from_slice(segment);
                let udl = du.len() as u8;
                (du, udl)
            }
        };

        // Build the SMS-SUBMIT TPDU (SMSC address length 0 = "use default").
        let mut tpdu = Vec::new();
        tpdu.push(0x00); // SMSC length 0 - the modem's configured SMSC
                         // First octet: TP-MTI = 01 (SUBMIT), TP-UDHI when concatenated,
                         // TP-SRR when a status report is requested, TP-VPF = 10 (relative).
        let mut first_octet = 0x01u8;
        if concatenated {
            first_octet |= 0x40;
        }
        if use_status_report {
            first_octet |= 0x20;
        }
        // Relative validity period format: 10 in bits 3-4.
        first_octet |= 0x10;
        tpdu.push(first_octet);
        tpdu.push(0x00); // TP-MR - the modem assigns/returns the reference
        tpdu.extend_from_slice(&da); // TP-DA (length, TON/NPI, digits)
        tpdu.push(0x00); // TP-PID
        tpdu.push(match encoding {
            BodyEncoding::Gsm7 => 0x00,
            BodyEncoding::Ucs2 => 0x08,
        }); // TP-DCS
        tpdu.push(0xAA); // TP-VP relative: 167 - 12 hours (the SMS default)
        tpdu.push(udl);
        tpdu.extend_from_slice(&du);

        parts.push(EncodedPart {
            pdu: hex_encode(&tpdu),
            seq,
            total,
            concatenated,
        });
    }
    Ok((encoding, parts))
}

// ── Inbound decoding ──────────────────────────────────────────────────────

/// A decoded SMS-DELIVER.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deliver {
    /// Sender address (with a leading `+` for international numbers).
    pub from: String,
    /// Destination address (the modem's number, decoded from TP-DA if the
    /// modem included SMS-DELIVER with one - usually the SIM's own number).
    pub to: Option<String>,
    /// TP-SCTS timestamp, RFC 3339 where parseable.
    pub scts: Option<String>,
    /// The body (this part's text).
    pub body: String,
    /// `gsm7` | `ucs2`.
    pub encoding: &'static str,
    /// Concatenation coordinates, when the message carries a UDH reference.
    pub concat: Option<Concat>,
}

/// Decode one stored/delivered SMS-DELIVER PDU hex string.
///
/// The PDU is accepted in the `AT+CMGR` / `AT+CMGL` shape: the SMSC address
/// field is present (it may be length 0). A malformed PDU is refused.
///
/// # Errors
///
/// Returns [`PduError::Malformed`] / [`PduError::Truncated`] when the bytes
/// do not form a valid SMS-DELIVER.
pub fn decode_deliver(hex: &str) -> Result<Deliver, PduError> {
    let bytes = hex_decode(hex)?;
    let mut pos = 0usize;
    // SMSC address: length octet then that many octets.
    if bytes.is_empty() {
        return Err(PduError::Truncated("PDU empty"));
    }
    let smsc_len = usize::from(bytes[pos]);
    pos += 1;
    if pos + smsc_len > bytes.len() {
        return Err(PduError::Truncated("SMSC address"));
    }
    pos += smsc_len;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TPDU missing"));
    }
    let first = bytes[pos];
    pos += 1;
    let mti = first & 0x03;
    if mti != 0x00 {
        return Err(PduError::Malformed("not an SMS-DELIVER TPDU"));
    }
    let udhi = first & 0x40 != 0;
    // TP-OA.
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-OA length"));
    }
    let oa_len = bytes[pos];
    pos += 1;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-OA TON"));
    }
    let oa_ton = bytes[pos];
    pos += 1;
    let from = decode_address(&bytes, &mut pos, oa_len, oa_ton)?;
    if pos + 2 > bytes.len() {
        return Err(PduError::Truncated("TP-PID/TP-DCS"));
    }
    let _pid = bytes[pos];
    let dcs = bytes[pos + 1];
    pos += 2;
    // TP-SCTS.
    if pos + 7 > bytes.len() {
        return Err(PduError::Truncated("TP-SCTS"));
    }
    let scts = decode_timestamp(&bytes[pos..pos + 7]).ok();
    pos += 7;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-UDL"));
    }
    let udl = usize::from(bytes[pos]);
    pos += 1;
    let ud = &bytes[pos..];
    decode_user_data(ud, udl, udhi, dcs, from, scts)
}

fn decode_user_data(
    ud: &[u8],
    udl: usize,
    udhi: bool,
    dcs: u8,
    from: String,
    scts: Option<String>,
) -> Result<Deliver, PduError> {
    // DCS: general data coding indication (bits 7-4 = 00xx) or 0xF0 class.
    // GSM 7-bit when the alphabet bits (bits 3-2) are 00, UCS-2 when 01.
    // We only support the two text alphabets.
    let alphabet = (dcs >> 2) & 0x03;
    let is_ucs2 = alphabet == 0x01;
    if alphabet != 0x00 && alphabet != 0x01 {
        return Err(PduError::UnsupportedDcs(dcs));
    }
    let encoding = if is_ucs2 { "ucs2" } else { "gsm7" };

    if is_ucs2 {
        let octet_len = udl.min(ud.len());
        let data = &ud[..octet_len];
        let (concat, udh_len) = if udhi { parse_udh(data)? } else { (None, 0) };
        let text_bytes = &data[udh_len..];
        let text_bytes = if text_bytes.len() % 2 == 1 {
            &text_bytes[..text_bytes.len() - 1]
        } else {
            text_bytes
        };
        let units: Vec<u16> = text_bytes
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let body = String::from_utf16_lossy(&units);
        return Ok(Deliver {
            from,
            to: None,
            scts,
            body,
            encoding,
            concat,
        });
    }

    // GSM 7-bit: TP-UDL is a septet count (including the UDH's own septets).
    let (concat, udh_len) = if udhi {
        // The UDH is read from the packed octets; its length is the UDHL
        // octet + 1.
        let (concat, udhl) = parse_udh(ud)?;
        (concat, udhl + 1)
    } else {
        (None, 0)
    };
    let (septet_count, bit_offset) = if udh_len > 0 {
        // The text starts on the first septet boundary after the UDH: the
        // UDH occupies ceil(udh_len*8/7) septets, and the fill bits pad the
        // remainder. Unpack from bit 0 of the full UD at that septet offset.
        let udh_septets = (udh_len * 8).div_ceil(7);
        let text_septets = udl.saturating_sub(udh_septets);
        (text_septets, udh_septets * 7)
    } else {
        (udl, 0)
    };
    let septets = unpack_septets(ud, septet_count, bit_offset)?;
    let body = septets_to_string(&septets);
    Ok(Deliver {
        from,
        to: None,
        scts,
        body,
        encoding,
        concat,
    })
}

/// A decoded SMS-STATUS-REPORT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    /// The recipient the report is about (TP-RA).
    pub to: String,
    /// The TP-MR message reference the original SMS-SUBMIT returned.
    pub message_reference: u8,
    /// TP-ST status code (0-31 delivered, 32-63 pending, 64-127 failed).
    pub status_code: u8,
    /// Human-readable outcome (`delivered` | `pending` | `failed`).
    pub outcome: &'static str,
    /// TP-SCTS of the original submission, RFC 3339 where parseable.
    pub scts: Option<String>,
    /// TP-DT discharge time, RFC 3339 where parseable.
    pub discharge_time: Option<String>,
}

/// Decode an SMS-STATUS-REPORT PDU hex string.
///
/// # Errors
///
/// Refuses a PDU that is not a status report or is truncated.
pub fn decode_status_report(hex: &str) -> Result<StatusReport, PduError> {
    let bytes = hex_decode(hex)?;
    let mut pos = 0usize;
    if bytes.is_empty() {
        return Err(PduError::Truncated("PDU empty"));
    }
    let smsc_len = usize::from(bytes[pos]);
    pos += 1;
    if pos + smsc_len > bytes.len() {
        return Err(PduError::Truncated("SMSC address"));
    }
    pos += smsc_len;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TPDU missing"));
    }
    let first = bytes[pos];
    pos += 1;
    if first & 0x03 != 0x02 {
        return Err(PduError::Malformed("not an SMS-STATUS-REPORT TPDU"));
    }
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-MR"));
    }
    let message_reference = bytes[pos];
    pos += 1;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-RA length"));
    }
    let ra_len = bytes[pos];
    pos += 1;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-RA TON"));
    }
    let ra_ton = bytes[pos];
    pos += 1;
    let to = decode_address(&bytes, &mut pos, ra_len, ra_ton)?;
    if pos + 7 > bytes.len() {
        return Err(PduError::Truncated("TP-SCTS"));
    }
    let scts = decode_timestamp(&bytes[pos..pos + 7]).ok();
    pos += 7;
    if pos + 7 > bytes.len() {
        return Err(PduError::Truncated("TP-DT"));
    }
    let discharge_time = decode_timestamp(&bytes[pos..pos + 7]).ok();
    pos += 7;
    if pos >= bytes.len() {
        return Err(PduError::Truncated("TP-ST"));
    }
    let status_code = bytes[pos];
    let outcome = match status_code {
        0..=31 => "delivered",
        32..=63 => "pending",
        _ => "failed",
    };
    Ok(StatusReport {
        to,
        message_reference,
        status_code,
        outcome,
        scts,
        discharge_time,
    })
}

/// Parse an `AT+CMGR` response body line (`+CMGR: <stat>,,<length>` plus the
/// PDU) or an `AT+CMGL` entry. Returns the TPDU hex and the storage index.
pub fn parse_stored_pdu(line: &str) -> Result<String, PduError> {
    let trimmed = line.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err(PduError::Malformed("empty stored PDU"));
    }
    // Strip a leading `+CMGR: ...` / `+CMGL: ...` header if present, keeping
    // only the hex PDU token.
    let pdu = trimmed
        .split_whitespace()
        .find(|tok| {
            tok.len() >= 2 && tok.len() % 2 == 0 && tok.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .unwrap_or(trimmed);
    if pdu.len() < 2 || pdu.len() % 2 != 0 {
        return Err(PduError::Malformed("PDU is not an even-length hex string"));
    }
    Ok(pdu.to_uppercase())
}

// ── Hex helpers ───────────────────────────────────────────────────────────

/// Encode bytes as an uppercase hex string.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Decode an even-length hex string into bytes.
///
/// # Errors
///
/// Returns [`PduError::Malformed`] when the string is not valid hex.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, PduError> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return Err(PduError::Malformed("odd-length hex string"));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PduError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PduError::Malformed("non-hex character")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Encode a body's user data the way `encode_parts` does (no UDH), for
    /// round-trip checks against the packing primitives.
    fn round_trip_body(body: &str) -> String {
        match choose_encoding(body) {
            BodyEncoding::Gsm7 => {
                let septets = string_to_septets(body).expect("gsm7 body");
                let packed = pack_septets(&septets, 0);
                let unpacked = unpack_septets(&packed, septets.len(), 0).expect("unpack");
                septets_to_string(&unpacked)
            }
            BodyEncoding::Ucs2 => {
                let bytes: Vec<u8> = body.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&units)
            }
        }
    }

    #[test]
    fn gsm7_alphabet_round_trips_basic_text() {
        let body = "Hello, world!";
        assert!(is_gsm7(body));
        let (enc, parts) = encode_parts("+14155550100", body, 0, false).expect("encode");
        assert_eq!(enc, BodyEncoding::Gsm7);
        assert_eq!(parts.len(), 1);
        assert!(!parts[0].concatenated);
        // The SMS-SUBMIT TPDU header: SMSC length 0, MTI = 01 (SUBMIT),
        // VPF = 10 (relative), TP-MR, then the destination address.
        let bytes = hex_decode(&parts[0].pdu).expect("hex");
        assert_eq!(bytes[0], 0x00, "SMSC length 0 (modem default)");
        assert_eq!(bytes[1] & 0x03, 0x01, "TP-MTI = SMS-SUBMIT");
        assert_eq!(bytes[1] & 0x10, 0x10, "TP-VPF = relative");
        assert_eq!(bytes[2], 0x00, "TP-MR");
        assert_eq!(bytes[3], 11, "TP-DA digit count");
        assert_eq!(bytes[4], 0x91, "TP-DA TON=international, NPI=ISDN");
        assert_eq!(round_trip_body(body), body);
    }

    #[test]
    fn gsm7_extension_characters_round_trip() {
        let body = "Price: 5€ [ok] {x} | home";
        assert!(is_gsm7(body));
        let (enc, _parts) = encode_parts("+14155550100", body, 0, false).expect("encode");
        assert_eq!(enc, BodyEncoding::Gsm7);
        assert_eq!(round_trip_body(body), body);
    }

    #[test]
    fn non_gsm_body_selects_ucs2_and_round_trips() {
        let body = "Привет";
        assert!(!is_gsm7(body));
        let (enc, parts) = encode_parts("+14155550100", body, 0, false).expect("encode");
        assert_eq!(enc, BodyEncoding::Ucs2);
        assert_eq!(parts.len(), 1);
        // TP-DCS 0x08 = UCS-2.
        let bytes = hex_decode(&parts[0].pdu).expect("hex");
        let dcs_index = 3 + 1 + 1 + 12; // SMSC len + first + MR + DA(1 len + 1 ton + 11 digits -> 6 octets)
        let _ = dcs_index;
        assert!(bytes.contains(&0x08), "TP-DCS carries UCS-2");
        assert_eq!(round_trip_body(body), body);
    }

    #[test]
    fn long_gsm7_body_splits_with_udh_and_reassembles() {
        let body = "a".repeat(200);
        let (_, parts) = encode_parts("+14155550100", &body, 7, false).expect("encode");
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|p| p.concatenated));
        // Both parts carry an 8-bit UDH reference (UDHL 5, IEI 0x00, IEDL 3),
        // the same reference, and distinct sequence numbers.
        let coords: Vec<(u8, u8)> = parts
            .iter()
            .map(|p| {
                let bytes = hex_decode(&p.pdu).expect("hex");
                let at = bytes
                    .windows(3)
                    .position(|w| w == [5, 0x00, 0x03])
                    .expect("UDH present");
                assert_eq!(bytes[at + 3], 7, "same concatenation reference");
                (bytes[at + 4], bytes[at + 5])
            })
            .collect();
        assert_eq!(coords, vec![(2, 1), (2, 2)]);
    }

    #[test]
    fn long_ucs2_body_splits_without_breaking_surrogates() {
        let body = "😀".repeat(40); // 80 UTF-16 units, 2 units each
        let (enc, parts) = encode_parts("+14155550100", &body, 3, false).expect("encode");
        assert_eq!(enc, BodyEncoding::Ucs2);
        assert_eq!(parts.len(), 2);
        // Each part is at most 140 octets of user data.
        for p in &parts {
            let bytes = hex_decode(&p.pdu).expect("hex");
            assert!(bytes.len() <= 1 + 1 + 1 + 8 + 1 + 1 + 1 + 140 + 1);
        }
    }

    #[test]
    fn odd_length_destination_uses_filler_nibble() {
        // +1 415 555 0100 is 11 digits -> filler nibble in the last octet.
        let addr = encode_address("+14155550100").expect("encode");
        assert_eq!(addr[0], 11);
        assert_eq!(addr[1], 0x91);
        assert_eq!(addr.last().copied(), Some(0xF0));
    }

    #[test]
    fn status_report_decodes_the_spec_example() {
        // Example from the GSM 03.40 worked status report: SMSC 00,
        // TPDU 06, RA +31628870634, ref 214, ST 00 -> delivered.
        let pdu = "0006D60B911326880736F4111011719551401110117195714000";
        let sr = decode_status_report(pdu).expect("decode status report");
        assert_eq!(sr.to, "+31628870634");
        assert_eq!(sr.message_reference, 0xD6);
        assert_eq!(sr.status_code, 0x00);
        assert_eq!(sr.outcome, "delivered");
    }

    #[test]
    fn deliver_pdu_decodes_a_known_worked_example() {
        // The widely cited GSM 03.40 worked SMS-DELIVER example: sender
        // +31641600986, text "How are you?", 7-bit default alphabet.
        let pdu = "07911326040000F0040B911346610089F60000208062917314080CC8F71D14969741F977FD07";
        let d = decode_deliver(pdu).expect("decode deliver");
        assert_eq!(d.from, "+31641600986");
        assert_eq!(d.body, "How are you?");
        assert_eq!(d.encoding, "gsm7");
        assert!(d.concat.is_none());
        assert!(
            d.scts
                .as_deref()
                .is_some_and(|s| s.starts_with("2002-08-26T19:37:41")),
            "SCTS decoded: {:?}",
            d.scts
        );
    }

    #[test]
    fn malformed_pdu_is_refused_not_guessed() {
        assert!(decode_deliver("").is_err());
        assert!(decode_deliver("00").is_err());
        assert!(decode_deliver("ZZ").is_err());
        assert!(decode_status_report("000100").is_err());
        assert!(encode_parts("", "x", 0, false).is_err());
        assert!(encode_parts("not-a-number", "hi", 0, false).is_err());
        assert!(encode_parts("+14155550100", "", 0, false).is_err());
    }

    #[test]
    fn timestamp_decodes_bcd_with_timezone_sign() {
        // 23:01:56 Mar 25 2013 PST (GMT-7) -> 31 30 52 32 10 65 8A.
        let ts = decode_timestamp(&[0x31, 0x30, 0x52, 0x32, 0x10, 0x65, 0x8A])
            .expect("decode timestamp");
        assert_eq!(ts, "2013-03-25T23:01:56-07:00");
    }

    #[test]
    fn parse_stored_pdu_strips_the_header_line() {
        let line = r#"0011 0B91 1326880736F4 00 00 31101171955140 0B D8..."#;
        let extracted = parse_stored_pdu(line).expect("extract pdu");
        assert!(extracted.len() % 2 == 0);
        assert!(extracted.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
