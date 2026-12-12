//! Acknowledgement policy: receiver-side decimation

use super::*;
use crate::RttEstimator;
use crate::congestion::{Controller, ControllerFactory};

fn server_with_decimation(decimation: Option<AckDecimationConfig>) -> ServerConfig {
    let mut transport = TransportConfig::default();
    transport.ack_decimation(decimation);
    ServerConfig {
        transport: Arc::new(transport),
        ..server_config()
    }
}

fn decimation_from_the_start() -> AckDecimationConfig {
    let mut decimation = AckDecimationConfig::default();
    decimation.startup_packets(0);
    decimation
}

/// Sends `total` bytes on a stream from the client to the server over a path with the given
/// one-way latency, the client using `controller` if given, and returns how long that took and
/// how many ACK frames the server sent meanwhile
fn transfer_to_server(
    decimation: Option<AckDecimationConfig>,
    one_way: Duration,
    controller: Option<Arc<dyn ControllerFactory + Send + Sync>>,
    total: usize,
) -> (Duration, u64) {
    let mut pair = Pair::new(Default::default(), server_with_decimation(decimation));
    pair.latency = one_way;
    let mut client = client_config_with_deterministic_pns();
    let mut transport = TransportConfig::default();
    // Skipped packet numbers would look like gaps and get an ACK of their own
    transport.deterministic_packet_numbers(true);
    if let Some(controller) = controller {
        transport
            .congestion_controller_factory(controller)
            .mtu_discovery_config(None);
    }
    client.transport_config(Arc::new(transport));
    let (client_ch, server_ch) = pair.connect_with(client);
    pair.drive();

    let s = pair.client_streams(client_ch).open(Dir::Uni).unwrap();
    let before = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
    let data = vec![0xAB; 64 * 1024];
    let start = pair.time;
    let (mut sent, mut received) = (0, 0);
    while received < total {
        while sent < total {
            match pair
                .client_send(client_ch, s)
                .write(&data[..data.len().min(total - sent)])
            {
                Ok(n) => sent += n,
                Err(WriteError::Blocked) => break,
                Err(e) => panic!("write failed: {e:?}"),
            }
        }
        pair.drive_client();
        deliver_one_at_a_time(&mut pair);
        assert!(pair.step(), "the transfer stalled");
        let mut recv = pair.server_recv(server_ch, s);
        if let Ok(mut chunks) = recv.read(true) {
            while let Ok(Some(chunk)) = chunks.next(usize::MAX) {
                assert!(chunk.bytes.iter().all(|&b| b == 0xAB));
                received += chunk.bytes.len();
            }
            let _ = chunks.finalize();
        };
    }
    assert_eq!(received, total);
    let acks = pair.server_conn_mut(server_ch).stats().frame_tx.acks - before;
    (pair.time - start, acks)
}

/// Hands the server the packets that have arrived one at a time, so that it gets a chance to
/// acknowledge after each, as it would if they arrived one after another
fn deliver_one_at_a_time(pair: &mut Pair) {
    let mut queued = mem::take(&mut pair.server.inbound);
    while queued.front().is_some_and(|packet| packet.0 <= pair.time) {
        pair.server.inbound.extend(queued.pop_front());
        pair.drive_server();
    }
    pair.server.inbound.extend(queued);
}

/// A controller that sends at a fixed rate and keeps at most twice the bandwidth-delay product in
/// flight, without making up for delayed ACKs
#[derive(Clone)]
struct FixedRate {
    rate: u64,
    window: u64,
    mtu: u16,
}

impl Controller for FixedRate {
    fn on_ack(&mut self, _: Instant, _: Instant, _: u64, _: bool, rtt: &RttEstimator) {
        let window = (self.rate as f64 * rtt.get().as_secs_f64() * 2.0) as u64;
        self.window = window.max(u64::from(self.mtu));
    }

    fn on_congestion_event(&mut self, _: Instant, _: Instant, _: bool, _: u64) {}

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }

    fn window(&self) -> u64 {
        // Admit a packet while the bytes in flight don't exceed the window, which quinn expresses
        // as "in flight + next packet < window"
        self.window + u64::from(self.mtu) + 1
    }

    fn pacing_rate_bytes_per_second(&self) -> Option<u64> {
        Some(self.rate)
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        10 * u64::from(self.mtu)
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

struct FixedRateFactory(u64);

impl ControllerFactory for FixedRateFactory {
    fn build(self: Arc<Self>, _: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(FixedRate {
            rate: self.0,
            window: 10 * u64::from(current_mtu),
            mtu: current_mtu,
        })
    }
}

/// With decimation the receiver acknowledges every tenth packet instead of every other one
#[test]
fn ack_decimation_sends_fewer_acks() {
    let _guard = subscribe();
    const TOTAL: usize = 4 << 20;
    let one_way = Duration::from_millis(5);
    let (_, every_other) = transfer_to_server(None, one_way, None, TOTAL);
    let (_, decimated) =
        transfer_to_server(Some(AckDecimationConfig::default()), one_way, None, TOTAL);
    info!(every_other, decimated, "server ACK frames");
    assert!(
        decimated * 3 < every_other,
        "decimated {decimated} vs every other {every_other}"
    );
}

/// A fixed-rate sender with a window of twice the bandwidth-delay product is as fast with a
/// decimating receiver as without, both when that window holds a few packets on a path shorter
/// than the timer granularity, and on a long path where decimation does cut the ACKs
#[test]
fn ack_decimation_keeps_fixed_rate_senders_going() {
    let _guard = subscribe();
    const TOTAL: usize = 2 << 20;
    // 100 Mbit/s over 0.2 ms holds two packets per round trip; 20 Mbit/s over 1 ms, two as well;
    // 100 Mbit/s over 20 ms, two hundred
    for (rate, one_way, fewer_acks) in [
        (12_500_000, Duration::from_micros(100), false),
        (2_500_000, Duration::from_micros(500), false),
        (12_500_000, Duration::from_millis(10), true),
    ] {
        let controller = Arc::new(FixedRateFactory(rate));
        let (plain, plain_acks) =
            transfer_to_server(None, one_way, Some(controller.clone()), TOTAL);
        let (decimated, decimated_acks) = transfer_to_server(
            Some(AckDecimationConfig::default()),
            one_way,
            Some(controller),
            TOTAL,
        );
        info!(
            rate,
            ?one_way,
            ?plain,
            ?decimated,
            plain_acks,
            decimated_acks,
            "fixed-rate transfer"
        );
        assert!(
            decimated.as_secs_f64() <= plain.as_secs_f64() * 1.05,
            "{rate} B/s over {one_way:?}: {decimated:?} with decimation, {plain:?} without"
        );
        if fewer_acks {
            assert!(
                decimated_acks * 3 < plain_acks,
                "{decimated_acks} ACKs with decimation, {plain_acks} without"
            );
        }
    }
}

/// A server that decimates from the first packet, connected over a path with a 12 ms RTT, right
/// after the client sent a burst of 30 packets within one round trip: the next packets the client
/// sends are acknowledged with decimation
fn decimating_pair() -> (Pair, ConnectionHandle, ConnectionHandle) {
    let mut pair = Pair::new(
        Default::default(),
        server_with_decimation(Some(decimation_from_the_start())),
    );
    pair.latency = Duration::from_millis(6);
    let (client_ch, server_ch) = pair.connect_with(client_config_with_deterministic_pns());
    pair.drive();
    // A pause of more than two round trips, so the burst starts the server's rate estimate afresh
    pair.time += Duration::from_millis(100);
    pair.drive();
    for _ in 0..30 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }
    let burst_arrival = pair.time + pair.latency;
    // Deliver the burst and let the server acknowledge it (in pairs: the rate isn't known yet)
    pair.time = burst_arrival;
    pair.drive_server();
    pair.drive_client();
    // Packets sent now arrive more than one round trip after the burst, but less than two
    pair.time = burst_arrival + Duration::from_millis(15) - pair.latency;
    (pair, client_ch, server_ch)
}

/// Steps time in 100 µs increments from `from` until the server has sent more than `before` ACK
/// frames, and returns how long after `from` that was
fn server_ack_after(
    pair: &mut Pair,
    server_ch: ConnectionHandle,
    before: u64,
    from: Instant,
    limit: Duration,
) -> Option<Duration> {
    let step = Duration::from_micros(100);
    let mut elapsed = Duration::ZERO;
    while elapsed <= limit {
        pair.time = from + elapsed;
        pair.drive_server();
        if pair.server_conn_mut(server_ch).stats().frame_tx.acks > before {
            return Some(elapsed);
        }
        elapsed += step;
    }
    None
}

/// While decimating, two or more packets are acknowledged a quarter of the RTT after the first
/// of them if no further packets arrive
#[test]
fn ack_decimation_acknowledges_pending_packets_after_a_quarter_rtt() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = decimating_pair();
    for _ in 0..3 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }
    let arrival = pair.time + pair.latency;
    let expected = pair.server_conn_mut(server_ch).rtt() / 4;
    let before = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
    let ack_at = server_ack_after(
        &mut pair,
        server_ch,
        before,
        arrival,
        Duration::from_millis(50),
    )
    .expect("no ACK within 50 ms");
    info!(?ack_at, ?expected, "three pending packets");
    assert!(
        ack_at >= expected && ack_at <= expected + Duration::from_micros(100),
        "ACK after {ack_at:?} instead of {expected:?}"
    );
}

/// While decimating, a lone packet still waits for the full `max_ack_delay`, as without
/// decimation
#[test]
fn ack_decimation_lone_packet_waits_max_ack_delay() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = decimating_pair();
    pair.client_conn_mut(client_ch).ping();
    pair.drive_client();
    let arrival = pair.time + pair.latency;
    let before = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
    let max_ack_delay = TransportParameters::default().max_ack_delay.into_inner();
    let expected = Duration::from_millis(max_ack_delay);
    let ack_at = server_ack_after(
        &mut pair,
        server_ch,
        before,
        arrival,
        Duration::from_millis(100),
    )
    .expect("no ACK within 100 ms");
    info!(?ack_at, "lone packet");
    assert!(
        ack_at >= expected && ack_at <= expected + Duration::from_micros(100),
        "ACK after {ack_at:?} instead of {expected:?}"
    );
}

/// Packets that arrive out of order are acknowledged immediately even while decimating, so the
/// sender detects losses as quickly as without decimation
#[test]
fn ack_decimation_acks_reordering_immediately() {
    let _guard = subscribe();
    let (mut pair, client_ch, server_ch) = decimating_pair();
    // Three pings in three packets; the network delivers the third one first
    for _ in 0..3 {
        pair.client_conn_mut(client_ch).ping();
        pair.drive_client();
    }
    let mut queued = mem::take(&mut pair.server.inbound);
    assert_eq!(queued.len(), 3);
    let last = queued.pop_back().unwrap();
    pair.server.inbound.push_back(last);
    let before = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
    pair.time += pair.latency;
    pair.drive_server();
    assert_eq!(
        pair.server_conn_mut(server_ch).stats().frame_tx.acks - before,
        1,
        "a gap must be reported at once"
    );
}

/// A slow flow is acknowledged exactly as without decimation
#[test]
fn ack_decimation_slow_flow_gets_no_extra_acks() {
    let _guard = subscribe();
    let server_acks = |decimation: Option<AckDecimationConfig>| {
        let mut pair = Pair::new(Default::default(), server_with_decimation(decimation));
        pair.latency = Duration::from_millis(5);
        let (client_ch, server_ch) = pair.connect_with(client_config_with_deterministic_pns());
        pair.drive();
        let before = pair.server_conn_mut(server_ch).stats().frame_tx.acks;
        // One packet every 3 ms: about three per round trip
        for _ in 0..40 {
            pair.client_conn_mut(client_ch).ping();
            pair.drive_client();
            pair.time += Duration::from_millis(3);
            pair.drive_server();
            pair.drive_client();
        }
        pair.drive();
        pair.server_conn_mut(server_ch).stats().frame_tx.acks - before
    };
    let every_other = server_acks(None);
    let decimated = server_acks(Some(decimation_from_the_start()));
    info!(every_other, decimated, "server ACK frames");
    assert_eq!(decimated, every_other);
}
