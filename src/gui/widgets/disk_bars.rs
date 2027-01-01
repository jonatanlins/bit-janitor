use crate::gui::theme;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::{Color, Element, Fill, Point, Rectangle, Renderer, Size, Theme};

const BAR_WIDTH_PX: f32 = 16.0;
const MIN_GAP_PX: f32 = 7.0;
const HATCH_STEP_PX: f32 = 6.0;

/// One kind of disk content. Without a color it is drawn as free space.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BarGroup {
    pub bytes: u64,
    pub color: Option<Color>,
}

/// Row of equal bars where each bar stands for the same share of the disk.
#[derive(Debug, Clone)]
struct DiskBars {
    groups: Vec<BarGroup>,
}

/// Splits `bar_count` bars between `sizes` by largest remainder. Every non-zero size gets at least
/// one bar, taken from the group with the most bars.
fn allocate_bars(sizes: &[u64], bar_count: usize) -> Vec<usize> {
    let total: u128 = sizes.iter().map(|&s| u128::from(s)).sum();
    if total == 0 {
        return vec![0; sizes.len()];
    }
    let scaled = |size: u64| u128::from(size) * bar_count as u128;
    let mut bars: Vec<usize> = sizes
        .iter()
        .map(|&s| (scaled(s) / total) as usize)
        .collect();
    let mut by_remainder: Vec<usize> = (0..sizes.len()).collect();
    by_remainder.sort_by_key(|&i| std::cmp::Reverse(scaled(sizes[i]) % total));
    let missing = bar_count - bars.iter().sum::<usize>();
    for &i in by_remainder.iter().take(missing) {
        bars[i] += 1;
    }
    for i in 0..sizes.len() {
        if sizes[i] > 0 && bars[i] == 0 {
            let widest = (0..bars.len()).max_by_key(|&j| bars[j]);
            if let Some(j) = widest.filter(|&j| bars[j] > 1) {
                bars[j] -= 1;
                bars[i] = 1;
            }
        }
    }
    bars
}

/// Draws diagonal lines clipped to the rounded bar at `x`.
fn draw_hatch(frame: &mut Frame, x: f32, height: f32) {
    let radius = BAR_WIDTH_PX / 2.0;
    let inside = |px: f32, py: f32| {
        let nearest_y = py.clamp(radius, height - radius);
        (px - radius).hypot(py - nearest_y) <= radius - 0.5
    };
    let stroke = Stroke::default()
        .with_color(theme::SURFACE_CONTAINER_HIGHEST)
        .with_width(1.5);
    let mut offset = HATCH_STEP_PX / 2.0;
    while offset < height + BAR_WIDTH_PX {
        let points: Vec<f32> = (0..=(BAR_WIDTH_PX as usize * 2))
            .map(|i| i as f32 / 2.0)
            .filter(|&px| inside(px, offset - px))
            .collect();
        if let (Some(&start), Some(&end)) = (points.first(), points.last()) {
            frame.stroke(
                &Path::line(
                    Point::new(x + start, offset - start),
                    Point::new(x + end, offset - end),
                ),
                stroke,
            );
        }
        offset += HATCH_STEP_PX;
    }
}

impl<Message> canvas::Program<Message> for DiskBars {
    type State = ();

    fn draw(
        &self,
        _state: &(),
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let bar_count = ((bounds.width + MIN_GAP_PX) / (BAR_WIDTH_PX + MIN_GAP_PX)) as usize;
        if bar_count < 2 {
            return vec![frame.into_geometry()];
        }
        let step = (bounds.width - BAR_WIDTH_PX) / (bar_count - 1) as f32;
        let sizes: Vec<u64> = self.groups.iter().map(|g| g.bytes).collect();
        let colors = allocate_bars(&sizes, bar_count)
            .into_iter()
            .zip(&self.groups)
            .flat_map(|(count, group)| std::iter::repeat_n(group.color, count));
        for (idx, color) in colors.enumerate() {
            let x = idx as f32 * step;
            match color {
                Some(color) => frame.fill(
                    &Path::rounded_rectangle(
                        Point::new(x, 0.0),
                        Size::new(BAR_WIDTH_PX, bounds.height),
                        (BAR_WIDTH_PX / 2.0).into(),
                    ),
                    color,
                ),
                None => draw_hatch(&mut frame, x, bounds.height),
            }
        }
        vec![frame.into_geometry()]
    }
}

pub fn disk_bars<'a, Message: 'a>(groups: Vec<BarGroup>, height: f32) -> Element<'a, Message> {
    iced::widget::canvas(DiskBars { groups })
        .width(Fill)
        .height(height)
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bars_match_shares_and_never_hide_a_small_group() {
        assert_eq!(
            allocate_bars(&[1480, 620, 710, 184, 2126], 48),
            vec![14, 6, 6, 2, 20]
        );
        assert_eq!(allocate_bars(&[1_000_000, 1, 0], 10), vec![9, 1, 0]);
        assert_eq!(allocate_bars(&[0, 0], 10), vec![0, 0]);
    }
}
