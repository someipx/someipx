//! CRC update tables in the bit order used by each profile.
const fn reflected_table32(poly: u32) -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = i as u32;
        let mut j = 0;
        while j < 8 {
            x = (x >> 1) ^ if x & 1 != 0 { poly } else { 0 };
            j += 1;
        }
        table[i] = x;
        i += 1;
    }
    table
}
const fn reflected_table(poly: u64) -> [u64; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = i as u64;
        let mut j = 0;
        while j < 8 {
            x = (x >> 1) ^ if x & 1 != 0 { poly } else { 0 };
            j += 1;
        }
        table[i] = x;
        i += 1;
    }
    table
}
const fn forward_table(poly: u16, shift: u32) -> [u16; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = (i as u16) << shift;
        let mut j = 0;
        while j < 8 {
            x = (x << 1) ^ if x & (0x80 << shift) != 0 { poly } else { 0 };
            j += 1;
        }
        table[i] = x;
        i += 1;
    }
    table
}
// Slice-by-eight: table n includes the contribution of n trailing zero
// octets. Eight independent lookups replace eight serial CRC dependencies.
const fn slices(poly: u64) -> [[u64; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    tables[0] = reflected_table(poly);
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let c = tables[n - 1][i];
            tables[n][i] = (c >> 8) ^ tables[0][c as u8 as usize];
            i += 1;
        }
        n += 1;
    }
    tables
}
const fn slices32(poly: u32) -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    tables[0] = reflected_table32(poly);
    let mut n = 1;
    while n < 8 {
        let mut i = 0;
        while i < 256 {
            let c = tables[n - 1][i];
            tables[n][i] = (c >> 8) ^ tables[0][c as u8 as usize];
            i += 1;
        }
        n += 1;
    }
    tables
}
static P4: [[u32; 256]; 8] = slices32(0xf4acfb13u32.reverse_bits());
static P7: [[u64; 256]; 8] = slices(0x42f0e1eba9ea3693u64.reverse_bits());
fn reflected32(parts: &[&[u8]], table: &[[u32; 256]; 8], mut c: u32) -> u32 {
    for part in parts {
        let (blocks, tail) = part.as_chunks::<8>();
        for block in blocks {
            let lo =
                (u32::from_le_bytes([block[0], block[1], block[2], block[3]]) ^ c).to_le_bytes();
            c = table[7][lo[0] as usize]
                ^ table[6][lo[1] as usize]
                ^ table[5][lo[2] as usize]
                ^ table[4][lo[3] as usize]
                ^ table[3][block[4] as usize]
                ^ table[2][block[5] as usize]
                ^ table[1][block[6] as usize]
                ^ table[0][block[7] as usize];
        }
        for &byte in tail {
            c = (c >> 8) ^ table[0][(c as u8 ^ byte) as usize];
        }
    }
    c
}
fn reflected(parts: &[&[u8]], table: &[[u64; 256]; 8], mut c: u64) -> u64 {
    for part in parts {
        let (blocks, tail) = part.as_chunks::<8>();
        for block in blocks {
            let b = (u64::from_le_bytes(*block) ^ c).to_le_bytes();
            c = table[7][b[0] as usize]
                ^ table[6][b[1] as usize]
                ^ table[5][b[2] as usize]
                ^ table[4][b[3] as usize]
                ^ table[3][b[4] as usize]
                ^ table[2][b[5] as usize]
                ^ table[1][b[6] as usize]
                ^ table[0][b[7] as usize];
        }
        for &byte in tail {
            c = (c >> 8) ^ table[0][(c as u8 ^ byte) as usize];
        }
    }
    c
}
const CCITT: [u16; 256] = forward_table(0x1021, 8);
const J1850: [u16; 256] = forward_table(0x1d, 0);
const H2F: [u16; 256] = forward_table(0x2f, 0);
pub(super) fn crc32(parts: &[&[u8]]) -> u64 {
    u64::from(!reflected32(parts, &P4, u32::MAX))
}
pub(super) fn crc64(parts: &[&[u8]]) -> u64 {
    !reflected(parts, &P7, u64::MAX)
}
pub(super) fn crc16(parts: &[&[u8]]) -> u64 {
    parts.iter().flat_map(|s| s.iter()).fold(u16::MAX, |c, b| {
        (c << 8) ^ CCITT[((c >> 8) as u8 ^ b) as usize]
    }) as u64
}
pub(super) fn crc8(parts: &[&[u8]], h2f: bool) -> u64 {
    // PRS_E2E_00513: P11 cancels the library's initial and final XOR.
    let (table, xor) = if h2f { (&H2F, 255) } else { (&J1850, 0) };
    (parts
        .iter()
        .flat_map(|s| s.iter())
        .fold(xor, |c, b| table[(c ^ b) as usize] as u8)
        ^ xor) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sliced_crc_matches_bitwise_reference_across_scatter_boundaries() {
        assert_eq!(std::mem::size_of_val(&P4), 8 * 1024);
        let data: Vec<u8> = (0..151).map(|n| (n * 193 + 17) as u8).collect();
        for (poly, mask, f) in [
            (
                0xf4acfb13u32.reverse_bits() as u64,
                u32::MAX as u64,
                crc32 as fn(&[&[u8]]) -> u64,
            ),
            (0x42f0e1eba9ea3693u64.reverse_bits(), u64::MAX, crc64),
        ] {
            let mut c = mask;
            for n in 0..=data.len() {
                for split in 0..=n.min(17) {
                    assert_eq!(f(&[&data[..split], &data[split..n]]), c ^ mask);
                }
                if let Some(&b) = data.get(n) {
                    c ^= u64::from(b);
                    for _ in 0..8 {
                        c = (c >> 1) ^ if c & 1 != 0 { poly } else { 0 };
                    }
                }
            }
        }
    }
}
