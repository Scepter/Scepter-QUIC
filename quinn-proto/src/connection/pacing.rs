//! Pacing of packet transmissions.

use crate::{Duration, Instant};

use tracing::warn;

/// A simple token-bucket pacer
///
/// The pacer's capacity is derived on a fraction of the congestion window
/// which can be sent in regular intervals
/// Once the bucket is empty, further transmission is blocked.
/// The bucket refills at a rate slightly faster
/// than one congestion window per RTT, as recommended in
/// <https://tools.ietf.org/html/draft-ietf-quic-recovery-34#section-7.7>
pub(super) struct Pacer {
    capacity: u64,
    last_window: u64,
    last_mtu: u16,
    tokens: u64,
    prev: Instant,
    /// The rate (bytes per second) set by the congestion controller, if it chose one (see
    /// [`Pacer::delay_at_rate`]); `None` while pacing follows the congestion window
    rate: Option<u64>,
}

impl Pacer {
    /// Obtains a new [`Pacer`].
    pub(super) fn new(smoothed_rtt: Duration, window: u64, mtu: u16, now: Instant) -> Self {
        let capacity = optimal_capacity(smoothed_rtt, window, mtu);
        Self {
            capacity,
            last_window: window,
            last_mtu: mtu,
            tokens: capacity,
            prev: now,
            rate: None,
        }
    }

    /// Record that a packet has been transmitted.
    pub(super) fn on_transmit(&mut self, packet_length: u16) {
        self.tokens = self.tokens.saturating_sub(packet_length.into())
    }

    /// Return how long we need to wait before sending `bytes_to_send`
    ///
    /// If we can send a packet right away, this returns `None`. Otherwise, returns `Some(d)`,
    /// where `d` is the time before this function should be called again.
    ///
    /// The 5/4 ratio used here comes from the suggestion that N = 1.25 in the draft IETF RFC for
    /// QUIC.
    pub(super) fn delay(
        &mut self,
        smoothed_rtt: Duration,
        bytes_to_send: u64,
        mtu: u16,
        window: u64,
        now: Instant,
    ) -> Option<Instant> {
        debug_assert_ne!(
            window, 0,
            "zero-sized congestion control window is nonsense"
        );

        if window != self.last_window || mtu != self.last_mtu || self.rate.is_some() {
            self.rate = None;
            self.capacity = optimal_capacity(smoothed_rtt, window, mtu);

            // Clamp the tokens
            self.tokens = self.capacity.min(self.tokens);
            self.last_window = window;
            self.last_mtu = mtu;
        }

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        // we disable pacing for extremely large windows
        if window > u64::from(u32::MAX) {
            return None;
        }

        let window = window as u32;

        let time_elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });

        if smoothed_rtt.as_nanos() == 0 {
            return None;
        }

        let elapsed_rtts = time_elapsed.as_secs_f64() / smoothed_rtt.as_secs_f64();
        let new_tokens = window as f64 * 1.25 * elapsed_rtts;
        self.tokens = self
            .tokens
            .saturating_add(new_tokens as _)
            .min(self.capacity);

        self.prev = now;

        // if we can already send a packet, there is no need for delay
        if self.tokens >= bytes_to_send {
            return None;
        }

        let unscaled_delay = smoothed_rtt
            .checked_mul((bytes_to_send.max(self.capacity) - self.tokens) as _)
            .unwrap_or(Duration::MAX)
            / window;

        // divisions come before multiplications to prevent overflow
        // this is the time at which the pacing window becomes empty
        Some(self.prev + (unscaled_delay / 5) * 4)
    }
}

impl Pacer {
    /// Return how long we need to wait before sending `bytes_to_send` at `rate` bytes per second
    ///
    /// Used instead of [`Pacer::delay`] when the congestion controller decides the sending rate
    /// itself (see `Controller::pacing_rate_bytes_per_second`). The bucket holds a burst of
    /// [`BURST_INTERVAL_NANOS`] worth of the rate, bounded like the window-based burst, and refills
    /// at exactly `rate`: unlike the window-based refill there is no extra headroom, because the
    /// rate already is the target. Fractions of a byte earned between calls are kept, so frequent
    /// calls at a low rate don't lose time.
    pub(super) fn delay_at_rate(
        &mut self,
        rate: u64,
        bytes_to_send: u64,
        mtu: u16,
        now: Instant,
    ) -> Option<Instant> {
        if rate == 0 {
            return None;
        }
        if self.rate != Some(rate) || mtu != self.last_mtu {
            self.capacity = rate_capacity(rate, mtu);
            self.tokens = self.capacity.min(self.tokens);
            self.rate = Some(rate);
            self.last_mtu = mtu;
        }

        // Refill on every call, even when the bucket already has enough: otherwise tokens left over
        // when the sender went idle would stack on top of a full refill for the idle time, and the
        // first burst afterwards could reach twice the capacity
        let elapsed = now.checked_duration_since(self.prev).unwrap_or_else(|| {
            warn!("received a timestamp early than a previous recorded time, ignoring");
            Default::default()
        });
        let earned = rate as u128 * elapsed.as_nanos() / NANOS_PER_SECOND;
        if earned > 0 {
            self.tokens = self
                .tokens
                .saturating_add(earned.min(u64::MAX as u128) as u64)
                .min(self.capacity);
            if self.tokens == self.capacity {
                // A full bucket doesn't bank more time
                self.prev = now;
            } else {
                // Only the time the earned bytes took is used up; the rest carries over
                let used = earned * NANOS_PER_SECOND / rate as u128;
                self.prev += Duration::from_nanos(used.min(u64::MAX as u128) as u64);
            }
        }

        if self.tokens >= bytes_to_send {
            return None;
        }

        // Wait only for what this packet lacks. Waiting for a whole burst, as the window-based
        // pacer does, would lose time on every late timer once the bucket is full: that pacer
        // makes up for it by refilling 25% faster than the window, but here the rate is the
        // target itself. Timer granularity batches the wake-ups anyway.
        let missing = bytes_to_send - self.tokens;
        let wait = (missing as u128 * NANOS_PER_SECOND).div_ceil(rate as u128);
        Some(self.prev + Duration::from_nanos(wait.min(u64::MAX as u128) as u64))
    }
}

/// Calculates a pacer capacity for a fixed `rate` in bytes per second
fn rate_capacity(rate: u64, mtu: u16) -> u64 {
    let capacity = (rate as u128 * BURST_INTERVAL_NANOS / NANOS_PER_SECOND) as u64;
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// Calculates a pacer capacity for a certain window and RTT
///
/// The goal is to emit a burst (of size `capacity`) in timer intervals
/// which compromise between
/// - ideally distributing datagrams over time
/// - constantly waking up the connection to produce additional datagrams
///
/// Too short burst intervals means we will never meet them since the timer
/// accuracy in user-space is not high enough. If we miss the interval by more
/// than 25%, we will lose that part of the congestion window since no additional
/// tokens for the extra-elapsed time can be stored.
///
/// Too long burst intervals make pacing less effective.
fn optimal_capacity(smoothed_rtt: Duration, window: u64, mtu: u16) -> u64 {
    let rtt = smoothed_rtt.as_nanos().max(1);

    let capacity = ((window as u128 * BURST_INTERVAL_NANOS) / rtt) as u64;

    // Small bursts are less efficient (no GSO), could increase latency and don't effectively
    // use the channel's buffer capacity. Large bursts might block the connection on sending.
    capacity.clamp(MIN_BURST_SIZE * mtu as u64, MAX_BURST_SIZE * mtu as u64)
}

/// The burst interval
///
/// The capacity will we refilled in 4/5 of that time.
/// 2ms is chosen here since framework timers might have 1ms precision.
/// If kernel-level pacing is supported later a higher time here might be
/// more applicable.
const BURST_INTERVAL_NANOS: u128 = 2_000_000; // 2ms

/// Allows some usage of GSO, and doesn't slow down the handshake.
const MIN_BURST_SIZE: u64 = 10;

/// Creating 256 packets took 1ms in a benchmark, so larger bursts don't make sense.
const MAX_BURST_SIZE: u64 = 256;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paces_at_controller_rate() {
        // 1 MB/s with 1000 byte packets: a burst is 2 ms of the rate, but at least 10 packets
        let rate = 1_000_000;
        let mtu = 1000;
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(50), 2_000_000, mtu, start);
        assert_eq!(pacer.delay_at_rate(rate, 1000, mtu, start), None);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        while pacer.delay_at_rate(rate, 1000, mtu, start).is_none() {
            pacer.on_transmit(mtu);
        }
        // Empty: the next packet of 1000 bytes takes 1 ms at 1 MB/s
        let next = pacer.delay_at_rate(rate, 1000, mtu, start).unwrap();
        assert_eq!(next, start + Duration::from_millis(1));

        // Over a long run the average is the rate, even though every timer fires late
        let mut now = start;
        let mut sent = 0u64;
        let end = start + Duration::from_secs(2);
        while now < end {
            match pacer.delay_at_rate(rate, 1000, mtu, now) {
                None => {
                    pacer.on_transmit(mtu);
                    sent += 1000;
                }
                // Wake up late, as timers with a millisecond granularity do
                Some(at) => now = at.max(now) + Duration::from_micros(730),
            }
        }
        let elapsed = (now - start).as_secs_f64();
        let achieved = sent as f64 / elapsed;
        assert!(
            (achieved - rate as f64).abs() < rate as f64 * 0.01,
            "{achieved} B/s instead of {rate}"
        );
    }

    #[test]
    fn rate_mode_burst_after_idle_is_one_bucket() {
        // 12.5 MB/s with 1200 byte packets: a bucket of 25 000 bytes
        let (rate, mtu) = (12_500_000, 1200);
        let start = Instant::now();
        let burst = |pacer: &mut Pacer, now: Instant| {
            let mut sent = 0;
            while pacer
                .delay_at_rate(rate, u64::from(mtu), mtu, now)
                .is_none()
            {
                pacer.on_transmit(mtu);
                sent += u64::from(mtu);
            }
            sent
        };

        // One packet, then the sender goes idle with most of the bucket left
        let mut pacer = Pacer::new(Duration::from_millis(50), 2_000_000, mtu, start);
        assert_eq!(pacer.delay_at_rate(rate, 1200, mtu, start), None);
        pacer.on_transmit(mtu);
        let sent = burst(&mut pacer, start + Duration::from_secs(1));
        assert!(sent <= pacer.capacity, "{sent} bytes at once after idling");

        // Switching from window-based pacing, whose bucket is full, doesn't add a refill on top
        let mut pacer = Pacer::new(Duration::from_millis(50), 2_000_000, mtu, start);
        let sent = burst(&mut pacer, start + Duration::from_millis(300));
        assert!(
            sent <= pacer.capacity,
            "{sent} bytes at once after switching"
        );
    }

    #[test]
    fn rate_mode_keeps_time_between_frequent_calls() {
        // 1 kB/s with 1200 byte packets, asked every 1.5 ms as a connection that keeps waking up
        // for received packets would be: every call earns a byte and a half, and the half must
        // carry over to the next call or a third of the rate is lost
        let (rate, mtu) = (1_000, 1200);
        let start = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(50), 2_000_000, mtu, start);
        // Empty the initial bucket, so that what follows measures the refill
        while pacer.delay_at_rate(rate, 1200, mtu, start).is_none() {
            pacer.on_transmit(mtu);
        }
        let mut now = start;
        let mut sent = 0u64;
        while now < start + Duration::from_secs(120) {
            now += Duration::from_micros(1500);
            if pacer.delay_at_rate(rate, 1200, mtu, now).is_none() {
                pacer.on_transmit(mtu);
                sent += 1200;
            }
        }
        let achieved = sent as f64 / (now - start).as_secs_f64();
        assert!(
            (achieved - rate as f64).abs() < rate as f64 * 0.02,
            "{achieved} B/s instead of {rate}"
        );
    }

    #[test]
    fn rate_change_resizes_the_burst() {
        let mtu = 1200;
        let now = Instant::now();
        let mut pacer = Pacer::new(Duration::from_millis(50), 2_000_000, mtu, now);
        pacer.delay_at_rate(100_000_000, 1200, mtu, now);
        // 2 ms at 100 MB/s
        assert_eq!(pacer.capacity, 200_000);
        pacer.delay_at_rate(10_000_000, 1200, mtu, now);
        assert_eq!(pacer.capacity, 20_000);
        assert!(pacer.tokens <= pacer.capacity);
        // Back to window-based pacing
        pacer.delay(Duration::from_millis(50), 1200, mtu, 2_000_000, now);
        assert_eq!(
            pacer.capacity,
            optimal_capacity(Duration::from_millis(50), 2_000_000, mtu)
        );
    }

    #[test]
    fn does_not_panic_on_bad_instant() {
        let old_instant = Instant::now();
        let new_instant = old_instant + Duration::from_micros(15);
        let rtt = Duration::from_micros(400);

        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 0, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1600, 1500, 1, old_instant)
                .is_none()
        );
        assert!(
            Pacer::new(rtt, 30000, 1500, new_instant)
                .delay(Duration::from_micros(0), 1500, 1500, 3000, old_instant)
                .is_none()
        );
    }

    #[test]
    fn derives_initial_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(Duration::from_millis(0), window, mtu, now);
        assert_eq!(pacer.capacity, MAX_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);

        let pacer = Pacer::new(rtt, 1, mtu, now);
        assert_eq!(pacer.capacity, MIN_BURST_SIZE * mtu as u64);
        assert_eq!(pacer.tokens, pacer.capacity);
    }

    #[test]
    fn adjusts_capacity() {
        let window = 2_000_000;
        let mtu = 1500;
        let rtt = Duration::from_millis(50);
        let now = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, pacer.capacity);
        let initial_tokens = pacer.tokens;

        pacer.delay(rtt, mtu as u64, mtu, window * 2, now);
        assert_eq!(
            pacer.capacity,
            (2 * window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens);

        pacer.delay(rtt, mtu as u64, mtu, window / 2, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 / 2 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );
        assert_eq!(pacer.tokens, initial_tokens / 2);

        pacer.delay(rtt, mtu as u64, mtu * 2, window, now);
        assert_eq!(
            pacer.capacity,
            (window as u128 * BURST_INTERVAL_NANOS / rtt.as_nanos()) as u64
        );

        pacer.delay(rtt, mtu as u64, 20_000, window, now);
        assert_eq!(pacer.capacity, 20_000_u64 * MIN_BURST_SIZE);
    }

    #[test]
    fn computes_pause_correctly() {
        let window = 2_000_000u64;
        let mtu = 1000;
        let rtt = Duration::from_millis(50);
        let old_instant = Instant::now();

        let mut pacer = Pacer::new(rtt, window, mtu, old_instant);
        let packet_capacity = pacer.capacity / mtu as u64;

        for _ in 0..packet_capacity {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        let pace_duration = Duration::from_nanos((BURST_INTERVAL_NANOS * 4 / 5) as u64);

        assert_eq!(
            pacer
                .delay(rtt, mtu as u64, mtu, window, old_instant)
                .expect("Send must be delayed")
                .duration_since(old_instant),
            pace_duration
        );

        // Refill half of the tokens
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity / 2);

        for _ in 0..packet_capacity / 2 {
            assert_eq!(
                pacer.delay(rtt, mtu as u64, mtu, window, old_instant),
                None,
                "When capacity is available packets should be sent immediately"
            );

            pacer.on_transmit(mtu);
        }

        // Refill all capacity by waiting more than the expected duration
        assert_eq!(
            pacer.delay(
                rtt,
                mtu as u64,
                mtu,
                window,
                old_instant + pace_duration * 3 / 2
            ),
            None
        );
        assert_eq!(pacer.tokens, pacer.capacity);
    }
}
