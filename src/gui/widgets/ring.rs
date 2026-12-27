use crate::gui::theme;
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, LineCap, Path, Stroke, path::Arc};
use iced::{Color, Element, Pixels, Point, Radians, Rectangle, Renderer, Theme};
use std::f32::consts::{FRAC_PI_2, TAU};

const HERO_BASE_DIMENSION: f32 = 256.0;
const HERO_CORE_RADIUS: f32 = 114.0;
const HERO_GLOW_RADIUS: f32 = 100.0;
const HERO_OUTER_RING_RADIUS: f32 = 118.0;
const HERO_MAIN_TRACK_RADIUS: f32 = 106.0;
const HERO_INNER_RING_1_RADIUS: f32 = 92.0;
const HERO_INNER_RING_2_RADIUS: f32 = 84.0;
const HERO_ACTIVE_ARC_SWEEP: f32 = TAU * 0.65;
const HERO_PULSE_FREQ: f32 = 3.0;
const GAUGE_STROKE_WIDTH: f32 = 4.0;

/// Circular hero scan/clean ring rendered with Iced `canvas`.
#[derive(Debug, Clone, Copy)]
pub struct HeroScanRing {
    pub busy: bool,
    pub has_selection: bool,
    pub anim_phase: f32,
}

impl HeroScanRing {
    fn pulse_wave(&self) -> f32 {
        (self.anim_phase * HERO_PULSE_FREQ).sin().abs()
    }

    fn draw_backdrop(&self, frame: &mut Frame<Renderer>, center: Point, scale: f32) {
        let core_bg = Path::circle(center, HERO_CORE_RADIUS * scale);
        frame.fill(&core_bg, theme::SURFACE_CONTAINER);

        let glow_alpha = if self.busy {
            0.22 + 0.12 * self.pulse_wave()
        } else if self.has_selection {
            0.22
        } else {
            0.08
        };
        let glow_circle = Path::circle(center, HERO_GLOW_RADIUS * scale);
        frame.fill(
            &glow_circle,
            theme::with_alpha(theme::SURFACE_VARIANT, glow_alpha * 2.5),
        );

        let outer_alpha = if self.busy {
            0.25 + 0.45 * self.pulse_wave()
        } else if self.has_selection {
            0.35
        } else {
            0.12
        };
        let outer_ring = Path::circle(center, HERO_OUTER_RING_RADIUS * scale);
        frame.stroke(
            &outer_ring,
            Stroke::default()
                .with_width(2.0 * scale)
                .with_color(theme::with_alpha(theme::PRIMARY, outer_alpha)),
        );
    }

    fn draw_primary_track(&self, frame: &mut Frame<Renderer>, center: Point, scale: f32) {
        let main_radius = HERO_MAIN_TRACK_RADIUS * scale;
        let track_ring = Path::circle(center, main_radius);
        frame.stroke(
            &track_ring,
            Stroke::default()
                .with_width(7.0 * scale)
                .with_color(theme::OUTLINE_VARIANT),
        );

        if self.busy {
            let start = -FRAC_PI_2 + (self.anim_phase * TAU);
            let arc_path = Path::new(|builder| {
                builder.arc(Arc {
                    center,
                    radius: main_radius,
                    start_angle: Radians(start),
                    end_angle: Radians(start + HERO_ACTIVE_ARC_SWEEP),
                });
            });
            frame.stroke(
                &arc_path,
                Stroke::default()
                    .with_width(7.0 * scale)
                    .with_line_cap(LineCap::Round)
                    .with_color(theme::PRIMARY),
            );
        } else {
            let ring_color = if self.has_selection {
                theme::PRIMARY
            } else {
                theme::OUTLINE
            };
            frame.stroke(
                &track_ring,
                Stroke::default()
                    .with_width(7.0 * scale)
                    .with_color(ring_color),
            );
        }
    }

    fn draw_inner_rings(frame: &mut Frame<Renderer>, center: Point, scale: f32) {
        let inner_1 = Path::circle(center, HERO_INNER_RING_1_RADIUS * scale);
        frame.stroke(
            &inner_1,
            Stroke::default()
                .with_width(1.5 * scale)
                .with_color(theme::with_alpha(theme::PRIMARY, 0.28)),
        );

        let inner_2 = Path::circle(center, HERO_INNER_RING_2_RADIUS * scale);
        frame.stroke(
            &inner_2,
            Stroke::default()
                .with_width(1.0 * scale)
                .with_color(theme::with_alpha(theme::PRIMARY_CONTAINER, 0.35)),
        );
    }
}

impl<Message> canvas::Program<Message> for HeroScanRing {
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
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let scale = bounds.width.min(bounds.height) / HERO_BASE_DIMENSION;

        self.draw_backdrop(&mut frame, center, scale);
        self.draw_primary_track(&mut frame, center, scale);
        Self::draw_inner_rings(&mut frame, center, scale);

        vec![frame.into_geometry()]
    }
}

/// Circular per-module status gauge ring (`64x64`px).
#[derive(Debug, Clone, Copy)]
pub struct ModuleGaugeRing {
    pub ratio: f32,
    pub color: Color,
    pub track_color: Color,
}

impl<Message> canvas::Program<Message> for ModuleGaugeRing {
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
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let radius = (bounds.width.min(bounds.height) / 2.0) - GAUGE_STROKE_WIDTH;

        let track = Path::circle(center, radius);
        frame.stroke(
            &track,
            Stroke::default()
                .with_width(GAUGE_STROKE_WIDTH)
                .with_color(self.track_color),
        );

        let clamped = self.ratio.clamp(0.0, 1.0);
        if clamped > 0.0 {
            let start = -FRAC_PI_2;
            let end = start + (clamped * TAU);
            let arc_path = Path::new(|builder| {
                builder.arc(Arc {
                    center,
                    radius,
                    start_angle: Radians(start),
                    end_angle: Radians(end),
                });
            });
            frame.stroke(
                &arc_path,
                Stroke::default()
                    .with_width(GAUGE_STROKE_WIDTH)
                    .with_line_cap(LineCap::Round)
                    .with_color(self.color),
            );
        }

        vec![frame.into_geometry()]
    }
}

pub fn hero_ring<'a, Message: 'a>(
    busy: bool,
    has_selection: bool,
    anim_phase: f32,
    size: impl Into<Pixels>,
) -> Element<'a, Message> {
    let px = size.into();
    iced::widget::canvas(HeroScanRing {
        busy,
        has_selection,
        anim_phase,
    })
    .width(px)
    .height(px)
    .into()
}

pub fn module_gauge<'a, Message: 'a>(
    ratio: f32,
    color: Color,
    track_color: Color,
    size: impl Into<Pixels>,
) -> Element<'a, Message> {
    let px = size.into();
    iced::widget::canvas(ModuleGaugeRing {
        ratio,
        color,
        track_color,
    })
    .width(px)
    .height(px)
    .into()
}
