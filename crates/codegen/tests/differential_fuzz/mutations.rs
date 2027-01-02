//! Systematic and adversarial wire byte mutation generator for differential decode probing.

use crate::Rng;

/// Generate systematic & adversarial wire byte mutations from valid canonical wire bytes:
/// - Every single prefix truncation `0..len` (testing partial-decode cleanup at every byte boundary)
/// - Trailing extra bytes (`0x00`, `0xFF`, partial TLV tag `[0x70]`)
/// - Systematic single-byte bit-flips & boundary replacements (`0x00`, `0x02`, `0x7F`, `0x80`, `0xFE`, `0xFF`)
/// - Multi-byte length-field / UTF-8 / UTF-16 surrogate / TLV tag corruptions
/// - Unknown TLV tag injections (wire types `0..=7`) and duplicate TLV tag injections on `RootTlv`
/// - Extension byte injections inside length-prefixed `CompactFramed` / `RootClassic`
pub(crate) fn generate_wire_mutations(
    rng: &mut Rng,
    valid_wire: &[u8],
    root_kind: usize,
    tlv_lw: usize,
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();

    // 1. Every prefix truncation `0..valid_wire.len()`.
    for cut in 0..valid_wire.len() {
        out.push(valid_wire[..cut].to_vec());
    }

    // 2. Trailing bytes after valid frame.
    for extra in [&[0x00u8][..], &[0xFF], &[0x70], &[0x00, 0x00]] {
        let mut m = valid_wire.to_vec();
        m.extend_from_slice(extra);
        out.push(m);
    }

    // 3. Systematic single-byte bit-flips and adversarial byte substitutions across the message.
    if !valid_wire.is_empty() {
        let step = (valid_wire.len() / 24).max(1);
        let mut pos = 0;
        while pos < valid_wire.len() {
            for &bit in &[0x01u8, 0x02, 0x10, 0x80, 0xFF] {
                let mut m = valid_wire.to_vec();
                m[pos] ^= bit;
                out.push(m);
            }
            for &rep in &[0x00u8, 0x02, 0xFE, 0xFF] {
                let mut m = valid_wire.to_vec();
                m[pos] = rep;
                out.push(m);
            }
            pos += step;
        }
    }

    // 4. Multi-byte corruptions (surrogates, overlong UTF-8, NaN/sNaN bit patterns, length inflation).
    if valid_wire.len() >= 4 {
        for _ in 0..10 {
            let mut m = valid_wire.to_vec();
            let off = rng.gen_usize(m.len() - 3);
            let pattern: [u8; 4] = *rng.choose(&[
                [0xED, 0xA0, 0x80, 0x00], // UTF-8 encoded high surrogate U+D800
                [0xC0, 0x80, 0x41, 0x00], // Overlong UTF-8 NUL
                [0xF4, 0x90, 0x80, 0x80], // Out-of-range codepoint > U+10FFFF
                [0xD8, 0x00, 0x00, 0x41], // UTF-16BE unpaired high surrogate
                [0x00, 0xD8, 0x41, 0x00], // UTF-16LE unpaired high surrogate
                [0xDC, 0x00, 0x00, 0x00], // UTF-16BE unpaired low surrogate
                [0x00, 0xDC, 0x00, 0x00], // UTF-16LE unpaired low surrogate
                [0x7F, 0x80, 0x00, 0x01], // IEEE-754 f32 signaling NaN
                [0xFF, 0xFF, 0xFF, 0xFF], // Max 32-bit length / tag
                [0x00, 0x00, 0x00, 0x00], // Zeroed 4-byte slice
            ]);
            m[off..off + 4].copy_from_slice(&pattern);
            out.push(m);
        }
    }

    // 5. TLV-specific structural mutations when root_kind == 1 (`RootTlv`).
    if root_kind == 1 && valid_wire.len() >= tlv_lw {
        append_tlv_mutations(&mut out, &valid_wire[tlv_lw..], tlv_lw);
    }

    // 6. Extension bytes inside 1-byte framed `CompactFramed` (`root_kind == 2`, PRS_SOMEIP_00371 / 00915).
    if root_kind == 2 && !valid_wire.is_empty() {
        let declared = usize::from(valid_wire[0]);
        if declared + 3 <= 255 && 1 + declared == valid_wire.len() {
            let mut ext = valid_wire.to_vec();
            ext[0] = (declared + 3) as u8;
            ext.extend_from_slice(&[0xDE, 0xAD, 0xBE]);
            out.push(ext);
        }
    }

    // 7. Pure pseudo-random byte streams.
    for _ in 0..4 {
        let len = rng.gen_range_usize(0, 48);
        let blob: Vec<u8> = (0..len).map(|_| rng.next_u64() as u8).collect();
        out.push(blob);
    }

    out
}

fn append_tlv_mutations(out: &mut Vec<Vec<u8>>, body: &[u8], tlv_lw: usize) {
    // (a) Prepend unknown TLV tag (data_id = 3333) for every wire type 0..=7 (must be skipped & accepted!).
    for wt in 0u8..=7 {
        let tag_u16: u16 = ((wt as u16) << 12) | 3333;
        let mut new_body = Vec::new();
        new_body.extend_from_slice(&tag_u16.to_be_bytes());
        match wt {
            0 => new_body.push(0xAA),
            1 => new_body.extend_from_slice(&[0xAA, 0xBB]),
            2 => new_body.extend_from_slice(&[1, 2, 3, 4]),
            3 => new_body.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]),
            4 => {
                new_body.extend_from_slice(&write_be_len(3, tlv_lw));
                new_body.extend_from_slice(&[9, 8, 7]);
            }
            5 => new_body.extend_from_slice(&[3, 9, 8, 7]),
            6 => new_body.extend_from_slice(&[0, 3, 9, 8, 7]),
            7 => new_body.extend_from_slice(&[0, 0, 0, 3, 9, 8, 7]),
            _ => unreachable!(),
        }
        new_body.extend_from_slice(body);
        if let Some(framed) = frame_be(&new_body, tlv_lw) {
            out.push(framed);
        }
    }
    // (b) Duplicate the entire TLV body (must be rejected as DuplicateTlvTag with zero leaks!).
    if !body.is_empty() {
        let mut dup_body = Vec::with_capacity(body.len() * 2);
        dup_body.extend_from_slice(body);
        dup_body.extend_from_slice(body);
        if let Some(framed) = frame_be(&dup_body, tlv_lw) {
            out.push(framed);
        }
    }
    // (c) Empty TLV body (missing required fields 1 & 42 -> must be rejected!).
    if let Some(framed) = frame_be(&[], tlv_lw) {
        out.push(framed);
    }
    // (d) Inflate required TLV union field 42 (`TlvChoice`) with 2 trailing padding bytes
    // (`PRS_SOMEIP_00371 / 00915 / 00229`), and re-tag with WireType 4 (`StaticLength`).
    if let Some(padded_body) = pad_tlv_field(body, 42, tlv_lw, &[0xAA, 0xBB])
        && let Some(framed) = frame_be(&padded_body, tlv_lw)
    {
        out.push(framed);
    }
}

fn write_be_len(len: usize, width: usize) -> Vec<u8> {
    match width {
        1 => vec![len as u8],
        2 => (len as u16).to_be_bytes().to_vec(),
        4 => (len as u32).to_be_bytes().to_vec(),
        _ => unreachable!(),
    }
}

fn frame_be(body: &[u8], width: usize) -> Option<Vec<u8>> {
    let fits = match width {
        1 => u8::try_from(body.len()).is_ok(),
        2 => u16::try_from(body.len()).is_ok(),
        4 => u32::try_from(body.len()).is_ok(),
        _ => false,
    };
    if !fits {
        return None;
    }
    let mut out = write_be_len(body.len(), width);
    out.extend_from_slice(body);
    Some(out)
}

fn read_be_len(bytes: &[u8], width: usize) -> Option<usize> {
    if bytes.len() < width {
        return None;
    }
    match width {
        1 => Some(usize::from(bytes[0])),
        2 => Some(usize::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
        4 => usize::try_from(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])).ok(),
        _ => None,
    }
}

fn pad_tlv_field(body: &[u8], target_id: u16, configured_lw: usize, pad: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut out = Vec::with_capacity(body.len() + pad.len());
    let mut found = false;
    while pos + 2 <= body.len() {
        let tag = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let wt = ((tag >> 12) & 0x07) as u8;
        let did = tag & 0x0FFF;
        pos += 2;
        if wt < 4 {
            let vlen = 1usize << wt;
            if pos + vlen > body.len() {
                return None;
            }
            out.extend_from_slice(&tag.to_be_bytes());
            out.extend_from_slice(&body[pos..pos + vlen]);
            pos += vlen;
        } else {
            let lw = if wt == 4 {
                configured_lw
            } else {
                1usize << (wt - 5)
            };
            let vlen = read_be_len(&body[pos..], lw)?;
            pos += lw;
            if pos + vlen > body.len() {
                return None;
            }
            if did == target_id && !found {
                let new_tag: u16 = (4u16 << 12) | did;
                let mut new_val = Vec::with_capacity(vlen + pad.len());
                new_val.extend_from_slice(&body[pos..pos + vlen]);
                new_val.extend_from_slice(pad);
                let framed_val = frame_be(&new_val, configured_lw)?;
                out.extend_from_slice(&new_tag.to_be_bytes());
                out.extend_from_slice(&framed_val);
                found = true;
            } else {
                out.extend_from_slice(&tag.to_be_bytes());
                out.extend_from_slice(&write_be_len(vlen, lw));
                out.extend_from_slice(&body[pos..pos + vlen]);
            }
            pos += vlen;
        }
    }
    (found && pos == body.len()).then_some(out)
}
