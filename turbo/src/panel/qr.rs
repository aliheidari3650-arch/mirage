//! Minimal, zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, EC Level L,
//! Versions 1..=14, up to 458 UTF-8 bytes) rendered as crisp SVG for the Web Panel.

/// Version metadata for Error Correction Level L (ISO/IEC 18004 Table 9).
struct VersionSpec {
    version: u8,
    size: usize,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
    align: &'static [usize],
}

const SPECS: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        size: 21,
        ec_per_block: 7,
        g1_blocks: 1,
        g1_data: 19,
        g2_blocks: 0,
        g2_data: 0,
        align: &[],
    },
    VersionSpec {
        version: 2,
        size: 25,
        ec_per_block: 10,
        g1_blocks: 1,
        g1_data: 34,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 18],
    },
    VersionSpec {
        version: 3,
        size: 29,
        ec_per_block: 15,
        g1_blocks: 1,
        g1_data: 55,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 22],
    },
    VersionSpec {
        version: 4,
        size: 33,
        ec_per_block: 20,
        g1_blocks: 1,
        g1_data: 80,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 26],
    },
    VersionSpec {
        version: 5,
        size: 37,
        ec_per_block: 26,
        g1_blocks: 1,
        g1_data: 108,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 30],
    },
    VersionSpec {
        version: 6,
        size: 41,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 34],
    },
    VersionSpec {
        version: 7,
        size: 45,
        ec_per_block: 20,
        g1_blocks: 2,
        g1_data: 78,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 22, 38],
    },
    VersionSpec {
        version: 8,
        size: 49,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 97,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 24, 42],
    },
    VersionSpec {
        version: 9,
        size: 53,
        ec_per_block: 30,
        g1_blocks: 2,
        g1_data: 116,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 26, 46],
    },
    VersionSpec {
        version: 10,
        size: 57,
        ec_per_block: 18,
        g1_blocks: 2,
        g1_data: 68,
        g2_blocks: 2,
        g2_data: 69,
        align: &[6, 28, 50],
    },
    VersionSpec {
        version: 11,
        size: 61,
        ec_per_block: 20,
        g1_blocks: 4,
        g1_data: 81,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 30, 54],
    },
    VersionSpec {
        version: 12,
        size: 65,
        ec_per_block: 24,
        g1_blocks: 2,
        g1_data: 92,
        g2_blocks: 2,
        g2_data: 93,
        align: &[6, 32, 58],
    },
    VersionSpec {
        version: 13,
        size: 69,
        ec_per_block: 26,
        g1_blocks: 4,
        g1_data: 107,
        g2_blocks: 0,
        g2_data: 0,
        align: &[6, 34, 62],
    },
    VersionSpec {
        version: 14,
        size: 73,
        ec_per_block: 30,
        g1_blocks: 3,
        g1_data: 115,
        g2_blocks: 1,
        g2_data: 116,
        align: &[6, 26, 46, 66],
    },
];

/// Encodes `text` as a standard scannable QR Code SVG (quiet zone = 4 modules).
/// Returns `None` only if `text.len()` exceeds Version 14 Level-L capacity (458 bytes).
pub fn encode_qr_svg(text: &str) -> Option<String> {
    let (size, modules) = encode_qr_matrix(text.as_bytes())?;
    let quiet = 4usize;
    let total = size + quiet * 2;
    let mut svg = String::with_capacity(size * size * 4);
    svg.push_str(&format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"176\" height=\"176\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\"><rect width=\"{total}\" height=\"{total}\" fill=\"#ffffff\"/><path fill=\"#000000\" d=\""
    ));
    for r in 0..size {
        for c in 0..size {
            if modules[r * size + c] {
                let x = c + quiet;
                let y = r + quiet;
                svg.push_str(&format!("M{x},{y}h1v1h-1z"));
            }
        }
    }
    svg.push_str("\"/></svg>");
    Some(svg)
}

/// Encodes `data` into a `(size, row-major dark-module Vec<bool>)` QR matrix.
pub fn encode_qr_matrix(data: &[u8]) -> Option<(usize, Vec<bool>)> {
    let spec = SPECS.iter().find(|s| {
        let total_data_cw = s.g1_blocks * s.g1_data + s.g2_blocks * s.g2_data;
        let count_bits = if s.version <= 9 { 8 } else { 16 };
        let needed_bits = 4 + count_bits + data.len() * 8;
        needed_bits <= total_data_cw * 8
    })?;

    let total_data_cw = spec.g1_blocks * spec.g1_data + spec.g2_blocks * spec.g2_data;
    let count_bits = if spec.version <= 9 { 8 } else { 16 };

    // 1. Build bit stream: Byte mode indicator (0100), length, data, terminator, pad bytes.
    let mut bits = BitBuf::new(total_data_cw * 8);
    bits.push(0b0100, 4);
    bits.push(data.len() as u32, count_bits);
    for &b in data {
        bits.push(b as u32, 8);
    }
    let rem = total_data_cw * 8 - bits.len;
    bits.push(0, rem.min(4));
    while bits.len % 8 != 0 {
        bits.push(0, 1);
    }
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_idx = 0usize;
    while bits.bytes.len() < total_data_cw {
        bits.bytes.push(pad_bytes[pad_idx & 1]);
        pad_idx += 1;
    }

    // 2. Split into RS blocks and interleave data + error correction codewords.
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.g1_blocks + spec.g2_blocks);
    let mut offset = 0usize;
    for _ in 0..spec.g1_blocks {
        let blk = &bits.bytes[offset..offset + spec.g1_data];
        offset += spec.g1_data;
        ec_blocks.push(rs_remainder(blk, spec.ec_per_block));
        data_blocks.push(blk);
    }
    for _ in 0..spec.g2_blocks {
        let blk = &bits.bytes[offset..offset + spec.g2_data];
        offset += spec.g2_data;
        ec_blocks.push(rs_remainder(blk, spec.ec_per_block));
        data_blocks.push(blk);
    }

    let max_data = spec.g1_data.max(spec.g2_data);
    let mut codewords =
        Vec::with_capacity(total_data_cw + (spec.g1_blocks + spec.g2_blocks) * spec.ec_per_block);
    for i in 0..max_data {
        for blk in &data_blocks {
            if i < blk.len() {
                codewords.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for blk in &ec_blocks {
            codewords.push(blk[i]);
        }
    }

    // 3. Place function patterns and data bits.
    let n = spec.size;
    let mut base = vec![false; n * n];
    let mut is_func = vec![false; n * n];
    draw_function_patterns(spec, &mut base, &mut is_func);
    place_codewords(n, &codewords, &mut base, &is_func);

    // 4. Evaluate all 8 masks and select minimum penalty.
    let mut best_mask = 0u8;
    let mut best_penalty = u32::MAX;
    let mut best_grid = Vec::new();
    for mask in 0u8..8 {
        let mut grid = base.clone();
        apply_mask(n, mask, &mut grid, &is_func);
        draw_format_bits(n, mask, &mut grid);
        let penalty = compute_penalty(n, &grid);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_mask = mask;
            best_grid = grid;
        }
    }
    let _ = best_mask;
    Some((n, best_grid))
}

struct BitBuf {
    bytes: Vec<u8>,
    len: usize,
}

impl BitBuf {
    fn new(cap_bits: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(cap_bits.div_ceil(8)),
            len: 0,
        }
    }

    fn push(&mut self, val: u32, num_bits: usize) {
        for i in (0..num_bits).rev() {
            let bit = ((val >> i) & 1) as u8;
            if self.len % 8 == 0 {
                self.bytes.push(0);
            }
            let last = self.bytes.last_mut().expect("pushed byte");
            *last |= bit << (7 - (self.len % 8));
            self.len += 1;
        }
    }
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut z = 0u8;
    for _ in 0..8 {
        if (y & 1) != 0 {
            z ^= x;
        }
        let carry = (x & 0x80) != 0;
        x <<= 1;
        if carry {
            x ^= 0x1D;
        }
        y >>= 1;
    }
    z
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_remainder(data: &[u8], degree: usize) -> Vec<u8> {
    let gen = rs_generator(degree);
    let mut rem = vec![0u8; degree];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[degree - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn set_func(n: usize, r: usize, c: usize, dark: bool, grid: &mut [bool], is_func: &mut [bool]) {
    grid[r * n + c] = dark;
    is_func[r * n + c] = true;
}

fn draw_finder(n: usize, top: usize, left: usize, grid: &mut [bool], is_func: &mut [bool]) {
    for dr in -1i32..=7 {
        for dc in -1i32..=7 {
            let rr = top as i32 + dr;
            let cc = left as i32 + dc;
            if rr >= 0 && cc >= 0 && (rr as usize) < n && (cc as usize) < n {
                let dark = (0..=6).contains(&dr)
                    && (0..=6).contains(&dc)
                    && (dr == 0
                        || dr == 6
                        || dc == 0
                        || dc == 6
                        || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
                set_func(n, rr as usize, cc as usize, dark, grid, is_func);
            }
        }
    }
}

fn draw_alignment(n: usize, cr: usize, cc: usize, grid: &mut [bool], is_func: &mut [bool]) {
    for dr in -2i32..=2 {
        for dc in -2i32..=2 {
            let dist = dr.abs().max(dc.abs());
            let dark = dist != 1;
            set_func(
                n,
                (cr as i32 + dr) as usize,
                (cc as i32 + dc) as usize,
                dark,
                grid,
                is_func,
            );
        }
    }
}

fn draw_function_patterns(spec: &VersionSpec, grid: &mut [bool], is_func: &mut [bool]) {
    let n = spec.size;
    // Timing patterns
    for i in 0..n {
        set_func(n, 6, i, i % 2 == 0, grid, is_func);
        set_func(n, i, 6, i % 2 == 0, grid, is_func);
    }
    // 3 finder patterns + separators
    draw_finder(n, 0, 0, grid, is_func);
    draw_finder(n, 0, n - 7, grid, is_func);
    draw_finder(n, n - 7, 0, grid, is_func);

    // Alignment patterns (skipping overlaps with finders)
    let len = spec.align.len();
    for (i, &r) in spec.align.iter().enumerate() {
        for (j, &c) in spec.align.iter().enumerate() {
            let overlaps_finder =
                (i == 0 && j == 0) || (i == 0 && j + 1 == len) || (i + 1 == len && j == 0);
            if !overlaps_finder {
                draw_alignment(n, r, c, grid, is_func);
            }
        }
    }

    // Reserve format information areas (values filled per mask)
    for i in 0..=8 {
        if i != 6 {
            set_func(n, 8, i, false, grid, is_func);
            set_func(n, i, 8, false, grid, is_func);
        }
    }
    for i in 0..8 {
        set_func(n, 8, n - 1 - i, false, grid, is_func);
    }
    for i in 0..7 {
        set_func(n, n - 1 - i, 8, false, grid, is_func);
    }
    // Dark module
    set_func(n, n - 8, 8, true, grid, is_func);

    // Version information (Versions >= 7)
    if spec.version >= 7 {
        let mut rem = spec.version as u32;
        for _ in 0..12 {
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        }
        let bits = ((spec.version as u32) << 12) | rem;
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = n - 11 + (i % 3);
            let b = i / 3;
            set_func(n, a, b, dark, grid, is_func);
            set_func(n, b, a, dark, grid, is_func);
        }
    }
}

fn draw_format_bits(n: usize, mask: u8, grid: &mut [bool]) {
    // EC Level L format indicator = 0b01
    let data = (0b01u32 << 3) | (mask as u32);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    let bits = ((data << 10) | rem) ^ 0x5412;

    // First copy (around top-left finder)
    for i in 0..=5 {
        grid[i * n + 8] = ((bits >> i) & 1) != 0;
    }
    grid[7 * n + 8] = ((bits >> 6) & 1) != 0;
    grid[8 * n + 8] = ((bits >> 7) & 1) != 0;
    grid[8 * n + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        grid[8 * n + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    // Second copy (top-right and bottom-left)
    for i in 0..8 {
        grid[8 * n + (n - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        grid[(n - 15 + i) * n + 8] = ((bits >> i) & 1) != 0;
    }
    grid[(n - 8) * n + 8] = true;
}

fn place_codewords(n: usize, codewords: &[u8], grid: &mut [bool], is_func: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = n as i32 - 1;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for vert in 0..n {
            let upward = ((right + 1) & 2) == 0;
            let r = if upward { n - 1 - vert } else { vert };
            for j in 0..2 {
                let c = (right - j) as usize;
                if !is_func[r * n + c] {
                    let dark = if bit_idx < total_bits {
                        ((codewords[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    grid[r * n + c] = dark;
                    bit_idx += 1;
                }
            }
        }
        right -= 2;
    }
}

fn apply_mask(n: usize, mask: u8, grid: &mut [bool], is_func: &[bool]) {
    for r in 0..n {
        for c in 0..n {
            if is_func[r * n + c] {
                continue;
            }
            let invert = match mask {
                0 => (r + c) % 2 == 0,
                1 => r % 2 == 0,
                2 => c % 3 == 0,
                3 => (r + c) % 3 == 0,
                4 => (r / 2 + c / 3) % 2 == 0,
                5 => (r * c) % 2 + (r * c) % 3 == 0,
                6 => ((r * c) % 2 + (r * c) % 3) % 2 == 0,
                7 => ((r + c) % 2 + (r * c) % 3) % 2 == 0,
                _ => false,
            };
            if invert {
                grid[r * n + c] = !grid[r * n + c];
            }
        }
    }
}

fn compute_penalty(n: usize, grid: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: runs of >= 5 same-colored modules in rows and columns
    for r in 0..n {
        let mut run_color = grid[r * n];
        let mut run_len = 1u32;
        for c in 1..n {
            if grid[r * n + c] == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = grid[r * n + c];
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    for c in 0..n {
        let mut run_color = grid[c];
        let mut run_len = 1u32;
        for r in 1..n {
            if grid[r * n + c] == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = grid[r * n + c];
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }

    // Rule 2: 2x2 blocks of same color
    for r in 0..(n - 1) {
        for c in 0..(n - 1) {
            let v = grid[r * n + c];
            if v == grid[r * n + c + 1]
                && v == grid[(r + 1) * n + c]
                && v == grid[(r + 1) * n + c + 1]
            {
                penalty += 3;
            }
        }
    }

    // Rule 3: finder-like 1:1:3:1:1 patterns with 4 light modules on either side
    const P1: [bool; 11] = [
        true, false, true, true, true, false, true, false, false, false, false,
    ];
    const P2: [bool; 11] = [
        false, false, false, false, true, false, true, true, true, false, true,
    ];
    for r in 0..n {
        for c in 0..=n.saturating_sub(11) {
            let row = &grid[r * n + c..r * n + c + 11];
            if row == P1 || row == P2 {
                penalty += 40;
            }
        }
    }
    for c in 0..n {
        for r in 0..=n.saturating_sub(11) {
            let mut m1 = true;
            let mut m2 = true;
            for k in 0..11 {
                let v = grid[(r + k) * n + c];
                if v != P1[k] {
                    m1 = false;
                }
                if v != P2[k] {
                    m2 = false;
                }
            }
            if m1 || m2 {
                penalty += 40;
            }
        }
    }

    // Rule 4: balance of dark modules
    let dark = grid.iter().filter(|&&b| b).count() as i32;
    let total = (n * n) as i32;
    let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
    penalty += (k.max(0) as u32) * 10;
    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_standard_v1_hello_world_and_long_turbo_uri() {
        let (size, grid) = encode_qr_matrix(b"HELLO").expect("V1 QR");
        assert_eq!(size, 21);
        // Verify top-left finder outer border and center 3x3
        assert!(grid[0]);
        assert!(grid[3 * 21 + 3]);
        assert!(!grid[21 + 1]);
        // Dark module at (4*V + 9, 8) = (13, 8)
        assert!(grid[13 * 21 + 8]);

        let long_uri = "turbo://alice:SuperSecret12345@vpn.example.com:443?mode=turbo&sni=www.microsoft.com&proto=udp,tcp&pin=sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA%3D&secret=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef#alice";
        let svg = encode_qr_svg(long_uri).expect("long URI must fit in <= V14");
        assert!(svg.starts_with("<svg "));
        assert!(svg.contains("fill=\"#000000\""));
    }
}
