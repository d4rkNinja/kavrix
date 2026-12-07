//! Optional, bounded transition when the workspace view changes.
//!
//! The transition is a purely presentational wipe over cells that the frame
//! has already composed: it keeps no buffer copy, no content snapshot, and no
//! secret. Its clock is wall time, so it finishes even when loading the next
//! view takes longer than the animation, and the event loop only redraws while
//! it is active. Reduced motion is honored by never starting it.

use std::time::{Duration, Instant};

use ratatui::Frame;
use ratatui::layout::Rect;

use super::theme::Theme;

/// Total transition length, inside the 100-200 ms interaction budget.
pub(crate) const DURATION: Duration = Duration::from_millis(160);

/// One in-flight workspace transition.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Transition {
    started: Instant,
    duration: Duration,
}

impl Transition {
    /// Starts a transition at the standard duration.
    #[must_use]
    pub(crate) fn start() -> Self {
        Self {
            started: Instant::now(),
            duration: DURATION,
        }
    }

    /// Builds a transition with an explicit clock, for deterministic tests.
    #[cfg(test)]
    fn started_at(started: Instant, duration: Duration) -> Self {
        Self { started, duration }
    }

    fn active_at(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started) < self.duration
    }

    fn remaining_at(&self, now: Instant) -> Duration {
        self.duration
            .saturating_sub(now.saturating_duration_since(self.started))
    }

    /// Whether the transition still has frames to draw.
    #[must_use]
    pub(crate) fn active(&self) -> bool {
        self.active_at(Instant::now())
    }

    /// Time left before the transition ends; used as the next poll deadline.
    #[must_use]
    pub(crate) fn remaining(&self) -> Duration {
        self.remaining_at(Instant::now())
    }

    /// Columns at the right edge still covered by the wipe, easing out from
    /// the full width to zero over the transition. Integer math keeps the
    /// calculation exact and free of float casts.
    #[must_use]
    pub(crate) fn covered(&self, width: u16) -> u16 {
        self.covered_at(width, Instant::now())
    }

    fn covered_at(&self, width: u16, now: Instant) -> u16 {
        let elapsed = now
            .saturating_duration_since(self.started)
            .min(self.duration);
        let remaining = self.duration.saturating_sub(elapsed).as_millis();
        let total = self.duration.as_millis().max(1);
        let scaled = u128::from(width) * remaining * remaining / (total * total);
        u16::try_from(scaled).unwrap_or(width).min(width)
    }
}

/// Draws the wipe mask over an already-rendered content area. Only cell
/// symbols and styles change; nothing is copied out of the buffer.
pub(crate) fn render(frame: &mut Frame, area: Rect, transition: &Transition, theme: Theme) {
    let covered = transition.covered(area.width);
    if covered == 0 || area.width == 0 || area.height == 0 {
        return;
    }
    let start = area.right().saturating_sub(covered);
    let blank = " ".repeat(usize::from(covered));
    let scanline = if theme.ascii { "|" } else { "│" };
    for y in area.top()..area.bottom() {
        frame
            .buffer_mut()
            .set_string(start, y, &blank, theme.hint());
        frame
            .buffer_mut()
            .set_string(start, y, scanline, theme.title());
    }
}

/// Whether a workspace transition may animate in this session.
///
/// `KAVRIX_REDUCED_MOTION` opts out explicitly, and a no-color session is
/// treated as reduced motion because the wipe relies on style contrast.
#[must_use]
pub(crate) fn transitions_enabled(color: bool) -> bool {
    let requested =
        std::env::var_os("KAVRIX_REDUCED_MOTION").map(|value| value.to_string_lossy().into_owned());
    motion_enabled(color, requested.as_deref())
}

/// Pure motion policy: color is required, and an explicit reduced-motion
/// value wins over the default.
#[must_use]
fn motion_enabled(color: bool, reduced_motion: Option<&str>) -> bool {
    if !color {
        return false;
    }
    match reduced_motion {
        None => true,
        Some(value) => matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false" | "no" | "off"
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{DURATION, Transition, motion_enabled};

    #[test]
    fn wipe_shrinks_monotonically_and_reaches_zero() {
        let start = Instant::now();
        let transition = Transition::started_at(start, DURATION);
        assert_eq!(transition.covered_at(80, start), 80);
        let middle = transition.covered_at(80, start + DURATION / 2);
        assert!(middle > 0 && middle < 80, "mid-wipe coverage was {middle}");
        assert_eq!(transition.covered_at(80, start + DURATION), 0);
        assert!(!transition.active_at(start + DURATION));
        assert_eq!(transition.remaining_at(start + DURATION), Duration::ZERO);
        // Past the deadline the clock is clamped instead of underflowing.
        assert_eq!(transition.covered_at(80, start + DURATION * 2), 0);
    }

    #[test]
    fn reduced_motion_and_no_color_disable_animation() {
        assert!(motion_enabled(true, None));
        assert!(!motion_enabled(false, None));
        for value in ["1", "true", "yes", "on"] {
            assert!(
                !motion_enabled(true, Some(value)),
                "{value} must reduce motion"
            );
        }
        for value in ["0", "false", "no", "off", ""] {
            assert!(motion_enabled(true, Some(value)), "{value} keeps animation");
        }
    }
}
