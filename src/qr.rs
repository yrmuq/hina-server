//! Minimal ISO/IEC 18004 Byte-mode QR encoder (EC Level L, Version 5: up to 106 bytes, 1 RS block).
use serde_json::{Value as V, json};

const VERSION: usize = 5;
const SIZE: usize = 17 + 4 * VERSION; // 37x37
const DATA_CW: usize = 108;
const EC_CW: usize = 26;
const ALIGN_CENTERS: [usize; 2] = [6, 30];

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1d;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(exp: usize) -> u8 {
    let mut x = 1u8;
    for _ in 0..exp {
        x = gf_mul(x, 2);
    }
    x
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut g = vec![1u8];
    for i in 0..degree {
        let root = gf_pow(i);
        let mut next = vec![0u8; g.len() + 1];
        for (j, &c) in g.iter().enumerate() {
            next[j] ^= c;
            next[j + 1] ^= gf_mul(c, root);
        }
        g = next;
    }
    g
}

fn rs_remainder(data: &[u8], degree: usize) -> Vec<u8> {
    let generator = rs_generator(degree);
    let mut rem = vec![0u8; degree];
    for &b in data {
        let factor = b ^ rem[0];
        rem.remove(0);
        rem.push(0);
        for (i, &g) in generator[1..].iter().enumerate() {
            rem[i] ^= gf_mul(g, factor);
        }
    }
    rem
}

fn bch_format(ec_bits: u16, mask: u16) -> u16 {
    let data = (ec_bits << 3) | mask;
    let mut d = data << 10;
    let poly = 0x537u16;
    for i in (0..5).rev() {
        if (d >> (i + 10)) & 1 != 0 {
            d ^= poly << i;
        }
    }
    ((data << 10) | (d & 0x3ff)) ^ 0x5412
}

fn encode_codewords(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.len() > DATA_CW - 2 {
        return None;
    }
    let mut bits: Vec<bool> = Vec::with_capacity(DATA_CW * 8);
    {
        let mut push = |val: usize, n: usize| {
            for i in (0..n).rev() {
                bits.push(((val >> i) & 1) != 0);
            }
        };
        push(0b0100, 4); // byte mode
        push(payload.len(), 8); // char count (Version 1..9)
        for &b in payload {
            push(b as usize, 8);
        }
    }
    let term = (DATA_CW * 8).saturating_sub(bits.len()).min(4);
    for _ in 0..term {
        bits.push(false);
    }
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut out = Vec::with_capacity(DATA_CW + EC_CW);
    for chunk in bits.chunks(8) {
        let mut b = 0u8;
        for &bit in chunk {
            b = (b << 1) | (bit as u8);
        }
        out.push(b);
    }
    let pads = [0xecu8, 0x11u8];
    let mut pi = 0;
    while out.len() < DATA_CW {
        out.push(pads[pi % 2]);
        pi += 1;
    }
    let ec = rs_remainder(&out, EC_CW);
    out.extend_from_slice(&ec);
    Some(out)
}

fn draw_finder(grid: &mut [Vec<i8>], r: usize, c: usize) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let rr = r as isize + dr;
            let cc = c as isize + dc;
            if rr < 0 || cc < 0 || rr >= SIZE as isize || cc >= SIZE as isize {
                continue;
            }
            let dark = (0..=6).contains(&dr)
                && (0..=6).contains(&dc)
                && (dr == 0
                    || dr == 6
                    || dc == 0
                    || dc == 6
                    || ((2..=4).contains(&dr) && (2..=4).contains(&dc)));
            grid[rr as usize][cc as usize] = if dark { 1 } else { 0 };
        }
    }
}

fn draw_alignment(grid: &mut [Vec<i8>], cr: usize, cc: usize) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let dark = dr.abs().max(dc.abs()) != 1;
            grid[(cr as isize + dr) as usize][(cc as isize + dc) as usize] =
                if dark { 1 } else { 0 };
        }
    }
}

fn place_format(grid: &mut [Vec<i8>], mask: u16) {
    // EC level L = 01
    let bits = bch_format(0b01, mask);
    let bit = |i: usize| if (bits >> i) & 1 != 0 { 1i8 } else { 0i8 };
    for i in 0..6 {
        grid[i][8] = bit(i);
    }
    grid[7][8] = bit(6);
    grid[8][8] = bit(7);
    grid[8][7] = bit(8);
    for i in 9..15 {
        grid[8][14 - i] = bit(i);
    }
    for i in 0..8 {
        grid[8][SIZE - 1 - i] = bit(i);
    }
    for i in 8..15 {
        grid[SIZE - 15 + i][8] = bit(i);
    }
    grid[4 * VERSION + 9][8] = 1; // dark module
}

fn apply_mask(base: &[Vec<i8>], is_data: &[Vec<bool>], mask: u16) -> Vec<Vec<u8>> {
    let mut g = vec![vec![0u8; SIZE]; SIZE];
    for r in 0..SIZE {
        for c in 0..SIZE {
            let mut v = if base[r][c] == 1 { 1u8 } else { 0u8 };
            if is_data[r][c] {
                let flip = match mask {
                    0 => (r + c) % 2 == 0,
                    1 => r % 2 == 0,
                    2 => c % 3 == 0,
                    3 => (r + c) % 3 == 0,
                    4 => (r / 2 + c / 3) % 2 == 0,
                    5 => ((r * c) % 2) + ((r * c) % 3) == 0,
                    6 => (((r * c) % 2) + ((r * c) % 3)) % 2 == 0,
                    _ => (((r + c) % 2) + ((r * c) % 3)) % 2 == 0,
                };
                if flip {
                    v ^= 1;
                }
            }
            g[r][c] = v;
        }
    }
    let mut fmt_grid = vec![vec![-1i8; SIZE]; SIZE];
    place_format(&mut fmt_grid, mask);
    for r in 0..SIZE {
        for c in 0..SIZE {
            if fmt_grid[r][c] != -1 {
                g[r][c] = fmt_grid[r][c] as u8;
            }
        }
    }
    g
}

fn penalty(g: &[Vec<u8>]) -> usize {
    let mut score = 0usize;
    for r in 0..SIZE {
        let mut run = 1usize;
        for c in 1..SIZE {
            if g[r][c] == g[r][c - 1] {
                run += 1;
            } else {
                if run >= 5 {
                    score += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += 3 + (run - 5);
        }
    }
    for c in 0..SIZE {
        let mut run = 1usize;
        for r in 1..SIZE {
            if g[r][c] == g[r - 1][c] {
                run += 1;
            } else {
                if run >= 5 {
                    score += 3 + (run - 5);
                }
                run = 1;
            }
        }
        if run >= 5 {
            score += 3 + (run - 5);
        }
    }
    for r in 0..SIZE - 1 {
        for c in 0..SIZE - 1 {
            let v = g[r][c];
            if g[r][c + 1] == v && g[r + 1][c] == v && g[r + 1][c + 1] == v {
                score += 3;
            }
        }
    }
    let dark: usize = g
        .iter()
        .flat_map(|row| row.iter())
        .map(|&v| v as usize)
        .sum();
    let total = SIZE * SIZE;
    let pct = (dark * 100) / total;
    score + (pct.abs_diff(50) / 5) * 10
}

pub fn encode_json(text: &str) -> Option<V> {
    let codewords = encode_codewords(text.as_bytes())?;
    let mut grid = vec![vec![-1i8; SIZE]; SIZE];
    draw_finder(&mut grid, 0, 0);
    draw_finder(&mut grid, 0, SIZE - 7);
    draw_finder(&mut grid, SIZE - 7, 0);
    for &r in &ALIGN_CENTERS {
        for &c in &ALIGN_CENTERS {
            if (r == 6 && c == 6) || (r == 6 && c == 30) || (r == 30 && c == 6) {
                continue;
            }
            draw_alignment(&mut grid, r, c);
        }
    }
    for i in 8..SIZE - 8 {
        let v = if i % 2 == 0 { 1i8 } else { 0i8 };
        if grid[6][i] == -1 {
            grid[6][i] = v;
        }
        if grid[i][6] == -1 {
            grid[i][6] = v;
        }
    }
    // Reserve format areas.
    place_format(&mut grid, 0);

    let mut is_data = vec![vec![false; SIZE]; SIZE];
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut right = SIZE as isize - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right -= 1;
            continue;
        }
        for step in 0..SIZE {
            let r = if upward { SIZE - 1 - step } else { step };
            for off in 0..2 {
                let c = (right - off) as usize;
                if grid[r][c] == -1 {
                    let b = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        let bit = (byte >> (7 - (bit_idx % 8))) & 1;
                        bit_idx += 1;
                        bit as i8
                    } else {
                        0
                    };
                    grid[r][c] = b;
                    is_data[r][c] = true;
                }
            }
        }
        right -= 2;
        upward = !upward;
    }

    let mut best_score = usize::MAX;
    let mut best_grid = None;
    for mask in 0u16..8 {
        let g = apply_mask(&grid, &is_data, mask);
        let sc = penalty(&g);
        if sc < best_score {
            best_score = sc;
            best_grid = Some(g);
        }
    }
    let final_grid = best_grid?;
    let rows: Vec<String> = final_grid
        .iter()
        .map(|row| {
            row.iter()
                .map(|&v| if v == 1 { '1' } else { '0' })
                .collect()
        })
        .collect();
    Some(json!({"size": SIZE, "rows": rows}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_otpauth_uri_with_valid_rs_and_structure() {
        let uri = "otpauth://totp/Hina:admin?secret=ABCDEFGHIJKLMNOPQRSTUVWXYZ234567&issuer=Hina";
        let qr = encode_json(uri).expect("should fit in version 5-L");
        assert_eq!(qr["size"], 37);
        let rows = qr["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 37);
        assert!(rows.iter().all(|r| r.as_str().unwrap().len() == 37));
        // Top-left finder corners and dark module check.
        assert_eq!(&rows[0].as_str().unwrap()[..7], "1111111");
        assert_eq!(rows[4 * VERSION + 9].as_str().unwrap().as_bytes()[8], b'1');
        // Verify RS remainder over full codeword vector equals zero.
        let cw = encode_codewords(uri.as_bytes()).unwrap();
        assert_eq!(cw.len(), DATA_CW + EC_CW);
        assert!(rs_remainder(&cw, EC_CW).iter().all(|&b| b == 0));
    }
}
