use crate::gui::theme;
use iced::border::Radius;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path};
use iced::{Color, Element, Fill, Pixels, Point, Rectangle, Renderer, Size, Theme};

const SEGMENT_GAP_PX: f32 = 2.0;
const MIN_SEGMENT_WIDTH_PX: f32 = 3.0;
const TRACK_RADIUS_PX: f32 = 6.0;
const SEGMENT_RADIUS_PX: f32 = 4.0;

/// Single proportional slice drawn inside [`BreakdownBar`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct BreakdownSegment {
    pub ratio: f32,
    pub color: Color,
}

/// Segmented horizontal disk usage breakdown bar rendered with Iced `canvas`.
#[derive(Debug, Clone)]
pub struct BreakdownBar {
    pub segments: Vec<BreakdownSegment>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct LaidOutSlice {
    x: f32,
    width: f32,
    color: Color,
}

fn layout_segments(segments: &[BreakdownSegment], total_width: f32) -> Vec<LaidOutSlice> {
    if total_width <= 0.0 {
        return Vec::new();
    }
    let positive: Vec<BreakdownSegment> = segments
        .iter()
        .copied()
        .filter(|seg| seg.ratio.is_finite() && seg.ratio > 0.0)
        .collect();
    if positive.is_empty() {
        return Vec::new();
    }

    let gap_total = SEGMENT_GAP_PX * (positive.len().saturating_sub(1) as f32);
    let usable_width = (total_width - gap_total).max(0.0);
    let sum_ratio: f32 = positive.iter().map(|s| s.ratio).sum();
    let scale = if sum_ratio > 1.0 { sum_ratio } else { 1.0 };

    let mut out = Vec::with_capacity(positive.len());
    let mut cursor_x = 0.0_f32;
    for seg in positive {
        let remaining = (total_width - cursor_x).max(0.0);
        if remaining < 1.0 {
            break;
        }
        let raw_w = usable_width * (seg.ratio / scale);
        let width = raw_w.max(MIN_SEGMENT_WIDTH_PX).min(remaining);
        out.push(LaidOutSlice {
            x: cursor_x,
            width,
            color: seg.color,
        });
        cursor_x += width + SEGMENT_GAP_PX;
    }
    out
}

impl<Message> canvas::Program<Message> for BreakdownBar {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry<Renderer>> {
        let mut frame = Frame::new(renderer, bounds.size());
        let track_radius = TRACK_RADIUS_PX.min(bounds.height / 2.0);
        let track = Path::rounded_rectangle(
            Point::ORIGIN,
            Size::new(bounds.width, bounds.height),
            Radius::new(track_radius),
        );
        frame.fill(&track, theme::SURFACE_CONTAINER_LOW);

        for slice in layout_segments(&self.segments, bounds.width) {
            let radius = SEGMENT_RADIUS_PX
                .min(bounds.height / 2.0)
                .min(slice.width / 2.0);
            let rect = Path::rounded_rectangle(
                Point::new(slice.x, 0.0),
                Size::new(slice.width, bounds.height),
                Radius::new(radius),
            );
            frame.fill(&rect, slice.color);
        }

        vec![frame.into_geometry()]
    }
}

/// Builds a full-width horizontal segmented space breakdown bar widget.
pub fn breakdown_bar<'a, Message: 'a>(
    segments: Vec<BreakdownSegment>,
    height: impl Into<Pixels>,
) -> Element<'a, Message> {
    iced::widget::canvas(BreakdownBar { segments })
        .width(Fill)
        .height(height.into())
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_segments_ignores_non_positive_and_stays_within_bounds() {
        let segments = vec![
            BreakdownSegment {
                ratio: 0.6,
                color: theme::PRIMARY,
            },
            BreakdownSegment {
                ratio: 0.0,
                color: theme::ERROR,
            },
            BreakdownSegment {
                ratio: -0.1,
                color: theme::ERROR,
            },
            BreakdownSegment {
                ratio: 0.4,
                color: theme::SECONDARY,
            },
        ];

        let laid_out = layout_segments(&segments, 200.0);
        assert_eq!(laid_out.len(), 2);
        assert_eq!(laid_out[0].x, 0.0);
        assert!(laid_out[0].width > laid_out[1].width);
        let last = laid_out.last().expect("two slices");
        assert!(last.x + last.width <= 200.5);
    }

    #[test]
    fn layout_segments_handles_zero_width_and_empty_input() {
        assert!(layout_segments(&[], 300.0).is_empty());
        assert!(
            layout_segments(
                &[BreakdownSegment {
                    ratio: 0.5,
                    color: theme::PRIMARY,
                }],
                0.0
            )
            .is_empty()
        );
    }
}
