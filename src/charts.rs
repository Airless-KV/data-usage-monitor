//! 2x4 Unicode Braille throughput graphs and shaded block progress bars.

/// Standard Braille dot bitmasks indexed as `[row 0..4][col 0..2]`.
const BRAILLE_DOTS: [[u32; 2]; 4] = [
    [0x01, 0x08],
    [0x02, 0x10],
    [0x04, 0x20],
    [0x40, 0x80],
];

/// Renders a 2x4 sub-cell Unicode Braille area graph of `values` into `height` rows of `width` chars.
/// Each character column represents 2 samples; vertical resolution is `height * 4`.
/// When `invert` is true, bars grow downward from the top edge (mirrored tx graph).
pub fn render_braille_area(
    values: &[f64],
    width: usize,
    height: usize,
    max_val: Option<f64>,
    invert: bool,
) -> Vec<String> {
    let w = width.max(1);
    let h = height.max(1);
    let sub_cols = w * 2;
    let sub_rows = h * 4;

    let mut vals: Vec<f64> = values.iter().map(|&v| v.max(0.0)).collect();
    if vals.len() < sub_cols {
        let mut padded = vec![0.0; sub_cols - vals.len()];
        padded.extend(vals);
        vals = padded;
    } else if vals.len() > sub_cols {
        vals = vals[vals.len() - sub_cols..].to_vec();
    }

    let mut peak = max_val.unwrap_or_else(|| vals.iter().copied().fold(0.0_f64, f64::max));
    if peak <= 0.0 {
        peak = 1.0;
    }

    let mut grid = vec![vec![false; sub_cols]; sub_rows];
    for (x, &val) in vals.iter().enumerate() {
        let norm = (val / peak).clamp(0.0, 1.0);
        let mut dots_up = (norm * sub_rows as f64).round() as usize;
        if val > 0.0 && dots_up == 0 {
            dots_up = 1;
        }
        for d in 0..dots_up.min(sub_rows) {
            let y = if invert { d } else { sub_rows - 1 - d };
            grid[y][x] = true;
        }
    }

    let mut lines = Vec::with_capacity(h);
    for char_row in 0..h {
        let mut row_str = String::with_capacity(w * 3);
        let base_y = char_row * 4;
        for char_col in 0..w {
            let base_x = char_col * 2;
            let mut mask = 0u32;
            for dy in 0..4 {
                for dx in 0..2 {
                    if grid[base_y + dy][base_x + dx] {
                        mask |= BRAILLE_DOTS[dy][dx];
                    }
                }
            }
            row_str.push(char::from_u32(0x2800 + mask).unwrap_or('⠀'));
        }
        lines.push(row_str);
    }
    lines
}

/// Renders a btop++-style mirrored split Braille graph `(rx_top_rows, tx_bottom_rows)`.
pub fn render_braille_split(
    rx_values: &[f64],
    tx_values: &[f64],
    width: usize,
    height: usize,
    max_val: Option<f64>,
) -> (Vec<String>, Vec<String>) {
    let h = height.max(2);
    let top_h = h.div_ceil(2).max(1);
    let bot_h = (h - top_h).max(1);
    let mut peak = max_val.unwrap_or_else(|| {
        rx_values
            .iter()
            .chain(tx_values.iter())
            .map(|&v| v.max(0.0))
            .fold(1.0_f64, f64::max)
    });
    if peak <= 0.0 {
        peak = 1.0;
    }
    let rx_rows = render_braille_area(rx_values, width, top_h, Some(peak), false);
    let tx_rows = render_braille_area(tx_values, width, bot_h, Some(peak), true);
    (rx_rows, tx_rows)
}

/// Renders a crisp block progress meter (`████████░░░░`).
pub fn render_bar(pct: f64, width: usize) -> String {
    let w = width.max(4);
    let clamped = pct.clamp(0.0, 100.0);
    let filled = ((clamped / 100.0) * w as f64).round() as usize;
    let filled = filled.min(w);
    let mut out = String::with_capacity(w * 3);
    for _ in 0..filled {
        out.push('█');
    }
    for _ in filled..w {
        out.push('░');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dual_split_and_inverted_braille_charts() {
        let up = render_braille_area(&[0.0, 100.0], 1, 1, Some(100.0), false);
        let down = render_braille_area(&[0.0, 100.0], 1, 1, Some(100.0), true);
        assert_eq!(up.len(), 1);
        assert_eq!(down.len(), 1);
        assert_eq!(up[0], char::from_u32(0x2800 + 0x08 + 0x10 + 0x20 + 0x80).unwrap().to_string());
        assert_eq!(down[0], up[0]);

        let half_up = render_braille_area(&[0.0, 50.0], 1, 1, Some(100.0), false);
        let half_down = render_braille_area(&[0.0, 50.0], 1, 1, Some(100.0), true);
        assert_eq!(half_up[0], char::from_u32(0x2800 + 0x20 + 0x80).unwrap().to_string());
        assert_eq!(half_down[0], char::from_u32(0x2800 + 0x08 + 0x10).unwrap().to_string());

        let (rx_rows, tx_rows) = render_braille_split(&[10.0, 50.0, 100.0], &[5.0, 25.0, 80.0], 8, 4, Some(100.0));
        assert_eq!(rx_rows.len(), 2);
        assert_eq!(tx_rows.len(), 2);
        assert_eq!(rx_rows[0].chars().count(), 8);
        assert_eq!(tx_rows[0].chars().count(), 8);
        assert_eq!(render_bar(50.0, 10).chars().count(), 10);
    }
}
