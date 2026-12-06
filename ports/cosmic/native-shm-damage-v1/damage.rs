// SPDX-License-Identifier: MIT OR Apache-2.0

/// Bound the pixels changed since the last Wayland presentation, in buffer coordinates.
/// Both complete, tightly packed ARGB buffers belong to the same softbuffer surface.
pub(super) fn changed_bounds(
    before: &[u8],
    after: &[u8],
    width: usize,
) -> Option<(u32, u32, u32, u32)> {
    let stride = width.checked_mul(4)?;
    if stride == 0 || before.len() != after.len() || before.len() % stride != 0 {
        return None;
    }
    let (mut left, mut right, mut top, mut bottom) = (width, 0, usize::MAX, 0);
    for (y, (previous, current)) in before
        .chunks_exact(stride)
        .zip(after.chunks_exact(stride))
        .enumerate()
    {
        if previous == current {
            continue;
        }
        let first = previous
            .iter()
            .zip(current)
            .position(|(a, b)| a != b)
            .unwrap()
            / 4;
        let last = previous
            .iter()
            .zip(current)
            .rposition(|(a, b)| a != b)
            .unwrap()
            / 4;
        left = left.min(first);
        right = right.max(last + 1);
        top = top.min(y);
        bottom = y + 1;
    }
    if top == usize::MAX {
        return None;
    }
    Some((
        left as u32,
        top as u32,
        (right - left) as u32,
        (bottom - top) as u32,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_pixels_need_no_damage() {
        assert_eq!(changed_bounds(&[17; 48], &[17; 48], 4), None);
    }

    #[test]
    fn includes_alpha_and_changes_at_opposite_edges() {
        let front = [0; 48];
        let mut next = front;
        next[15] = 0x80;
        next[32] = 0x41;
        assert_eq!(changed_bounds(&front, &next, 4), Some((0, 0, 4, 3)));
    }

    #[test]
    fn compares_with_the_displayed_frame_when_reusing_an_older_buffer() {
        let a = [0; 48];
        let mut b = a;
        b[26] = 1;
        assert_eq!(changed_bounds(&a, &b, 4), Some((2, 1, 1, 1)));
        assert_eq!(changed_bounds(&b, &a, 4), Some((2, 1, 1, 1)));
    }
}
