//! Delays between two attempts to reach a target.

use std::time::Duration;

/// Exponential backoff with jitter, so that many subscriptions lost at once do
/// not all come back at the same instant.
pub(crate) struct Backoff {
    min: Duration,
    max: Duration,
    next: Duration,
}

impl Backoff {
    pub(crate) fn new(min: Duration, max: Duration) -> Self {
        Self {
            min: min.min(max),
            max,
            next: min.min(max),
        }
    }

    /// Changes the longest delay, without starting over.
    pub(crate) fn set_max(&mut self, max: Duration) {
        self.max = max;
        self.min = self.min.min(max);
        self.next = self.next.min(max);
    }

    /// Starts over from the shortest delay, after a successful attempt.
    pub(crate) fn reset(&mut self) {
        self.next = self.min;
    }

    /// Jumps to the longest delay, for failures that retrying will not fix.
    pub(crate) fn saturate(&mut self) {
        self.next = self.max;
    }

    /// The delay to wait now, between half and all of the current step.
    pub(crate) fn delay(&mut self) -> Duration {
        let step = self.next;
        self.next = step.saturating_mul(2).min(self.max);

        // Without randomness the delay is still valid, only not spread.
        let mut random = [0; 4];
        let _ = aws_lc_rs::rand::fill(&mut random);
        let entropy = u32::from_le_bytes(random);
        let half = step / 2;
        half + half.mul_f64(f64::from(entropy % 1000) / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delays_double_up_to_the_maximum() {
        let ms = Duration::from_millis;
        let mut backoff = Backoff::new(ms(100), ms(300));

        for step in [100, 200, 300, 300] {
            let delay = backoff.delay();
            assert!(delay >= ms(step / 2) && delay <= ms(step), "{delay:?}");
        }
        backoff.reset();
        assert!(backoff.delay() <= ms(100));
        backoff.saturate();
        assert!(backoff.delay() >= ms(150));
    }

    #[test]
    fn delays_are_spread() {
        let mut backoff = Backoff::new(Duration::from_secs(1), Duration::from_secs(1));
        let first = backoff.delay();

        assert!((0..32).any(|_| backoff.delay() != first));
    }

    #[test]
    fn the_first_delay_respects_a_short_maximum() {
        let max = Duration::from_millis(50);
        let mut backoff = Backoff::new(Duration::from_millis(100), max);

        assert!(backoff.delay() <= max);
    }
}
