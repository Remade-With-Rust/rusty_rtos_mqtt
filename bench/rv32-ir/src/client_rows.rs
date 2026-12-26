//! The client whole: publishing, the receive loop, subscribing, connecting.
use crate::rig::row;
use crate::{mix, mix_slice, reps};
use core::hint::black_box;
use rusty_rtos_mqtt_core::client::{AckReply, Clock, Event, EventHandler, NoStore, SubscriptionType};
use rusty_rtos_mqtt_core::outbound::{RetainHandling, Subscription};
use rusty_rtos_mqtt_core::reader::{Recv, Sent, Transport};
use rusty_rtos_mqtt_core::state::{QoS, Record};
use rusty_rtos_mqtt_core::writer::ConnectInfo;
use rusty_rtos_mqtt_core::{Connect, ConnectionStatus, MqttContext, OutgoingPublish};

/// A socket: what the broker will say next, and a tally of what we said.
struct Wire<'a> {
    rx: &'a [u8],
    /// The most one `recv` returns.
    chunk: usize,
    /// The most one `writev` takes; a small one forces the gather to resume.
    room: usize,
    tally: u32,
}
impl Transport for Wire<'_> {
    fn recv(&mut self, into: &mut [u8]) -> Recv {
        let n = into.len().min(self.rx.len()).min(self.chunk);
        if n == 0 {
            return Recv::Nothing;
        }
        let (head, tail) = self.rx.split_at(n);
        into[..n].copy_from_slice(head);
        self.rx = tail;
        Recv::Bytes(n)
    }
    fn send(&mut self, bytes: &[u8]) -> Sent {
        self.tally = mix_slice(self.tally, bytes);
        Sent::Bytes(bytes.len())
    }
    fn writev(&mut self, parts: &[&[u8]]) -> Sent {
        let mut total = 0;
        for p in parts {
            self.tally = mix_slice(self.tally, p);
            total += p.len();
        }
        Sent::Bytes(total.min(self.room))
    }
}

struct Tick(u32);
impl Clock for Tick {
    fn now_ms(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }
}

struct Seen(u32);
impl EventHandler for Seen {
    fn on_event(&mut self, e: &Event<'_>, _: &mut AckReply<'_>) -> bool {
        let mut h = mix(self.0, u32::from(e.packet_type) << 16 | u32::from(e.packet_id));
        h = mix_slice(mix_slice(h, e.reason_codes), e.properties);
        if let Some(p) = &e.publish {
            h = mix_slice(mix_slice(h, p.topic_name), p.payload);
        }
        self.0 = h;
        true
    }
}

const TEMPERATURE: &[u8] = b"\x30\x25\x00\x1fhome/kitchen/sensor/temperature\x0021.5";

/// One connected context over a 1 KiB buffer, and everything it needs.
fn with<R>(size: usize, f: impl FnOnce(&mut MqttContext<'_>, &mut Tick, &mut Seen) -> R) -> R {
    let mut network = [0u8; 1024];
    let (mut o, mut i) = ([Record::default(); 8], [Record::default(); 8]);
    let mut acks = [0u8; 32];
    let mut c = MqttContext::new(&mut network[..size]);
    c.enable_qos(&mut o, &mut i, &mut acks);
    c.connect_status = ConnectionStatus::Connected;
    f(&mut c, &mut Tick(0), &mut Seen(1))
}

/// QoS 0 and QoS 1 telemetry out, each PUBACK read back.
fn publish(n: u32, room: usize) -> u64 {
    with(1024, |c, clock, seen| {
        let mut wire = Wire { rx: &[], chunk: 1024, room, tally: 1 };
        for _ in 0..n {
            let id = c.next_packet_id();
            for (qos, properties) in [
                (QoS::AtMostOnce, &b""[..]),
                (QoS::AtLeastOnce, b"\x03\x00\x0atext/plain"),
            ] {
                let p = OutgoingPublish {
                    qos,
                    dup: false,
                    retain: false,
                    topic_name: b"home/kitchen/sensor/temperature",
                    payload: b"{\"celsius\":21.5,\"rh\":40}",
                    properties,
                };
                let r = c.publish(&mut wire, clock, None::<&mut NoStore>, black_box(&p), id);
                wire.tally = mix(wire.tally, u32::from(r.is_ok()));
            }
            let ack = [0x40, 2, (id >> 8) as u8, id as u8];
            let mut back = Wire { rx: &ack, chunk: 1024, room, tally: wire.tally };
            let r = c.process_loop(&mut back, clock, None::<&mut NoStore>, seen);
            wire.tally = mix(back.tally, u32::from(r.is_ok()));
        }
        u64::from(mix(wire.tally, seen.0))
    })
}

/// One QoS 0 packet per read, one QoS 1 to acknowledge, and the idle pass.
fn receive(n: u32) -> u64 {
    with(1024, |c, clock, seen| {
        let mut h = 1;
        for k in 0..n {
            let id = k as u8;
            let door = [
                0x32, 0x0b, 0, 4, b'd', b'o', b'o', b'r', 1, id, 0, b'o', b'n',
            ];
            for rx in [TEMPERATURE, &door, &[]] {
                let mut wire = Wire { rx: black_box(rx), chunk: 1024, room: 1024, tally: h };
                let r = c.process_loop(&mut wire, clock, None::<&mut NoStore>, seen);
                h = mix(wire.tally, r.map_or(0x100, |()| c.index() as u32));
            }
        }
        u64::from(mix(h, seen.0))
    })
}

/// A burst: nine packets in one read, then the same bytes twenty at a time.
fn burst(n: u32) -> u64 {
    // QoS 0; QoS 2 in with its PUBREL; SUBACK; UNSUBACK; PINGRESP; QoS 0 x3.
    const STREAM: &[u8] = b"\x30\x05\x00\x01a\x00x\
        \x34\x07\x00\x01b\x00\x31\x00y\
        \x62\x02\x00\x31\
        \x90\x05\x00\x05\x00\x01\x02\
        \xb0\x04\x00\x06\x00\x00\
        \xd0\x00\
        \x30\x13\x00\x04home\x0a\x03\x00\x07text/pt!!\
        \x30\x05\x00\x01c\x00z\
        \x30\x07\x00\x01d\x02\x01\x01q";
    with(256, |c, clock, seen| {
        let mut h = 1;
        for _ in 0..n {
            for chunk in [256, 20] {
                let mut wire = Wire { rx: black_box(STREAM), chunk, room: 1024, tally: h };
                while !wire.rx.is_empty() {
                    let r = c.process_loop(&mut wire, clock, None::<&mut NoStore>, seen);
                    let code = r.map_or_else(|_| 0x100, |()| 0) + c.index() as u32;
                    wire.tally = mix(wire.tally, code);
                }
                h = wire.tally;
            }
        }
        u64::from(mix(h, seen.0))
    })
}

const fn sub(topic_filter: &'static [u8], qos: QoS) -> Subscription<'static> {
    Subscription {
        topic_filter,
        qos,
        no_local: false,
        retain_as_published: false,
        retain_handling: RetainHandling::OnSubscribe,
    }
}

fn subscribe(n: u32) -> u64 {
    const LIST: &[Subscription<'static>] = &[
        sub(b"home/+/sensor/+", QoS::AtLeastOnce),
        sub(b"$share/pool/devices/+/up", QoS::AtMostOnce),
        sub(b"devices/8f3a21c0/commands/#", QoS::ExactlyOnce),
    ];
    with(256, |c, clock, _| {
        let mut wire = Wire { rx: &[], chunk: 1, room: 1024, tally: 1 };
        for _ in 0..n {
            for server_wildcards in [1, 0] {
                c.properties.server.wildcard_available = server_wildcards;
                let r = c.validate_subscriptions(black_box(LIST), 7, SubscriptionType::Subscribe);
                wire.tally = mix(wire.tally, u32::from(r.is_ok()));
            }
            c.properties.server.wildcard_available = 1;
            let r = c.subscribe(&mut wire, clock, black_box(LIST), 7, &[]);
            wire.tally = mix(wire.tally, u32::from(r.is_ok()));
            let r = c.unsubscribe(&mut wire, clock, black_box(LIST), 8, b"\x26\x00\x01k\x00\x01v");
            wire.tally = mix(wire.tally, u32::from(r.is_ok()));
        }
        u64::from(wire.tally)
    })
}

fn connect(n: u32) -> u64 {
    with(256, |c, clock, _| {
        let mut h = 1;
        let ask = Connect {
            info: ConnectInfo {
                clean_session: true,
                keep_alive_seconds: 60,
                username: Some(b"device"),
                password: Some(b"hunter2"),
            },
            client_identifier: b"sensor-8f3a21c0",
            properties: &[],
            will: None,
        };
        for _ in 0..n {
            c.connect_status = ConnectionStatus::NotConnected;
            let mut wire = Wire {
                rx: black_box(b"\x20\x0e\x00\x00\x0b\x21\x00\x14\x27\x00\x01\x00\x00\x22\x00\x08"),
                chunk: 256,
                room: 1024,
                tally: h,
            };
            let mut present = false;
            let r = c.connect(&mut wire, clock, None::<&mut NoStore>, black_box(&ask), 0, &mut present);
            h = mix(wire.tally, u32::from(r.is_ok()) << 1 | u32::from(present));
            h = mix(h, u32::from(c.properties.server.receive_max));
            let r = c.disconnect(&mut wire, clock, Some(0), &[]);
            h = mix(wire.tally ^ h, u32::from(r.is_ok()));
        }
        u64::from(h)
    })
}

pub fn run() {
    row("client_publish", || publish(reps(150), 1024));
    row("client_publish_short", || publish(reps(100), 9));
    row("client_receive", || receive(reps(150)));
    row("client_burst", || burst(reps(40)));
    row("client_subscribe", || subscribe(reps(100)));
    row("client_connect", || connect(reps(50)));
}
