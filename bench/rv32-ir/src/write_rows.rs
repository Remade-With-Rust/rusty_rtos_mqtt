//! What leaves: the property builder and every packet writer.
use crate::parse_rows::LONG;
use crate::rig::row;
use crate::{mix, reps};
use core::hint::black_box;
use rusty_rtos_mqtt_core::state::QoS;
use rusty_rtos_mqtt_core::writer::{ConnectInfo, WillInfo};
use rusty_rtos_mqtt_core::{
    ack_packet_size, connect_packet_size, encode_variable_length, publish_packet_size,
    serialize_ack, serialize_connect, serialize_disconnect, serialize_publish,
    serialize_publish_header, serialize_subscribe, serialize_unsubscribe, subscribe_packet_size,
    unsubscribe_packet_size, Connect, OutgoingPublish, PropertyBuilder, RetainHandling,
    Subscription, Will,
};

/// Every byte once, on the first repetition; afterwards just the length.
#[inline(always)]
fn wrote(h: u32, first: bool, bytes: &[u8]) -> u32 {
    let mut h = mix(h, bytes.len() as u32);
    if first {
        for b in bytes {
            h = mix(h, u32::from(*b));
        }
    }
    h
}

const LENGTHS_COMMON: &[u32] = &[0, 2, 42, 100, 127, 131, 300, 1024];
const LENGTHS_ODD: &[u32] = &[128, 16_383, 16_384, 2_097_151, 2_097_152, 268_435_455];

fn encodes(lengths: &[u32], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for length in black_box(lengths) {
            let mut b = [0u8; 4];
            let written = encode_variable_length(black_box(&mut b), *length);
            h = mix(mix(h, written as u32), u32::from_le_bytes(b));
        }
        let mut short = [0u8; 1];
        h = mix(h, encode_variable_length(&mut short, black_box(200)) as u32);
    }
    u64::from(h)
}

const PROPS: &[u8] = b"\x03\x00\x0atext/plain\x26\x00\x02id\x00\x04a1b2";
const PUBS_COMMON: &[OutgoingPublish<'static>] = &[
    OutgoingPublish {
        qos: QoS::AtMostOnce,
        dup: false,
        retain: false,
        topic_name: b"home/kitchen/sensor/temperature",
        payload: b"21.5",
        properties: &[],
    },
    OutgoingPublish {
        qos: QoS::AtLeastOnce,
        dup: false,
        retain: true,
        topic_name: b"devices/8f3a21c0/shadow/update",
        payload: b"{\"state\":{\"reported\":{\"on\":true}}}",
        properties: &[],
    },
];
const PUBS_ODD: &[OutgoingPublish<'static>] = &[
    OutgoingPublish {
        qos: QoS::ExactlyOnce,
        dup: true,
        retain: false,
        topic_name: b"a",
        payload: &[],
        properties: PROPS,
    },
    OutgoingPublish {
        qos: QoS::AtLeastOnce,
        dup: false,
        retain: false,
        topic_name: b"log",
        payload: &[0x55; 300],
        properties: PROPS,
    },
    // Refused: DUP at QoS 0.
    OutgoingPublish {
        qos: QoS::AtMostOnce,
        dup: true,
        retain: false,
        topic_name: b"log",
        payload: b"x",
        properties: &[],
    },
];

fn publishes(corpus: &[OutgoingPublish<'_>], n: u32) -> u64 {
    let mut b = [0u8; 400];
    let mut h = 1;
    for k in 0..n {
        for p in black_box(corpus) {
            let Ok(size) = publish_packet_size(p, black_box(4096)) else {
                h = mix(h, 0x100);
                continue;
            };
            h = mix(h, size.packet_size);
            h = match serialize_publish(black_box(&mut b), p, 7, size.remaining_length) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x200 + e as u32),
            };
            h = match serialize_publish_header(black_box(&mut b), p, 7, size.remaining_length) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x300 + e as u32),
            };
        }
    }
    u64::from(h)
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
const SUBS: &[Subscription<'static>] = &[
    sub(b"home/+/sensor/+", QoS::AtLeastOnce),
    sub(b"devices/8f3a21c0/commands/#", QoS::ExactlyOnce),
    Subscription {
        topic_filter: b"a",
        qos: QoS::AtMostOnce,
        no_local: true,
        retain_as_published: true,
        retain_handling: RetainHandling::Never,
    },
];

/// Acks, SUBSCRIBE and UNSUBSCRIBE without properties: a session's traffic.
fn control(n: u32) -> u64 {
    let mut b = [0u8; 128];
    let mut h = 1;
    for k in 0..n {
        for kind in [0x40u8, 0x50, 0x62, 0x70] {
            h = match serialize_ack(black_box(&mut b), black_box(kind), 7, None, &[]) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x100 + e as u32),
            };
        }
        let subs = black_box(SUBS);
        let lengths = subs.iter().map(|s| s.topic_filter.len());
        if let Ok(size) = subscribe_packet_size(lengths.clone(), 0, 4096) {
            h = match serialize_subscribe(&mut b, subs, &[], 9, size.remaining_length) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x200 + e as u32),
            };
        }
        if let Ok(size) = unsubscribe_packet_size(lengths, 0, 4096) {
            h = match serialize_unsubscribe(&mut b, subs, &[], 10, size.remaining_length) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x300 + e as u32),
            };
        }
    }
    u64::from(h)
}

/// CONNECT with and without a will, acks with properties, DISCONNECT.
fn control_odd(n: u32) -> u64 {
    let plain = Connect {
        info: ConnectInfo {
            clean_session: true,
            keep_alive_seconds: 60,
            username: None,
            password: None,
        },
        client_identifier: b"sensor-8f3a21c0",
        properties: &[],
        will: None,
    };
    let full = Connect {
        info: ConnectInfo {
            clean_session: false,
            keep_alive_seconds: 300,
            username: Some(b"device"),
            password: Some(b"hunter2hunter2"),
        },
        client_identifier: b"sensor-8f3a21c0",
        properties: &[0x21, 0, 20],
        will: Some(Will {
            info: WillInfo {
                qos: QoS::AtLeastOnce,
                retain: true,
            },
            topic_name: b"devices/8f3a21c0/status",
            payload: b"offline",
            properties: &[0x18, 0, 0, 0, 5],
        }),
    };
    let mut b = [0u8; 200];
    let mut h = 1;
    for k in 0..n {
        for c in black_box(&[plain, full]) {
            if let Ok(size) = connect_packet_size(c) {
                h = match serialize_connect(&mut b, c, size.remaining_length) {
                    Ok(n) => wrote(mix(h, size.packet_size), k == 0, &b[..n]),
                    Err(e) => mix(h, 0x100 + e as u32),
                };
            }
        }
        for (kind, code, props) in black_box(&[
            (0x40u8, 0x97u8, PROPS),
            (0x50, 0x10, &[][..]),
            (0x62, 0x10, &[]),
        ]) {
            h = match ack_packet_size(4096, props.len()) {
                Ok(s) => mix(h, s.packet_size),
                Err(e) => mix(h, 0x200 + e as u32),
            };
            h = match serialize_ack(&mut b, *kind, 7, Some(*code), props) {
                Ok(n) => wrote(h, k == 0, &b[..n]),
                Err(e) => mix(h, 0x300 + e as u32),
            };
        }
        h = match serialize_disconnect(&mut b, black_box(Some(0x04)), PROPS, 26) {
            Ok(n) => wrote(h, k == 0, &b[..n]),
            Err(e) => mix(h, 0x400 + e as u32),
        };
    }
    u64::from(h)
}

/// The properties a device puts on a PUBLISH and on a CONNECT.
fn build(n: u32) -> u64 {
    let mut b = [0u8; 128];
    let mut h = 1;
    let bit = |r: Result<(), rusty_rtos_mqtt_core::BuilderError>| match r {
        Ok(()) => 1,
        Err(e) => 2 + e as u32,
    };
    for k in 0..n {
        let buffer = black_box(&mut b[..]);
        if let Ok(mut p) = PropertyBuilder::new(buffer) {
            let kind = black_box(Some(0x30u8));
            h = mix(h, bit(p.message_expiry(black_box(3600), kind)));
            h = mix(h, bit(p.content_type(black_box(b"application/json"), kind)));
            h = mix(h, bit(p.response_topic(black_box(b"devices/8f3a21c0/reply"), kind)));
            h = mix(h, bit(p.topic_alias(black_box(3), kind)));
            h = mix(h, bit(p.user_property(black_box(b"type"), black_box(b"event"), kind)));
            h = mix(wrote(h, k == 0, p.section()), p.fields());
        }
        if let Ok(mut p) = PropertyBuilder::new(&mut b) {
            let kind = black_box(Some(0x10u8));
            h = mix(h, bit(p.session_expiry(black_box(3600), kind)));
            h = mix(h, bit(p.receive_max(black_box(20), kind)));
            h = mix(h, bit(p.max_packet_size(black_box(1024), kind)));
            h = mix(wrote(h, k == 0, p.section()), p.fields());
        }
    }
    u64::from(h)
}

/// Refusals, no room, subscription ids of every width, no packet type.
fn build_odd(n: u32) -> u64 {
    let mut b = [0u8; 40];
    let mut h = 1;
    let bit = |r: Result<(), rusty_rtos_mqtt_core::BuilderError>| match r {
        Ok(()) => 1,
        Err(e) => 2 + e as u32,
    };
    for k in 0..n {
        for id in black_box(&[1u32, 300, 20_000, 3_000_000, 0]) {
            if let Ok(mut p) = PropertyBuilder::new(&mut b) {
                h = mix(h, bit(p.subscription_id(*id, None)));
                h = mix(h, bit(p.user_property(b"k", black_box(b"v"), None)));
                h = mix(h, bit(p.user_property(b"", black_box(b"v"), None)));
                h = mix(h, bit(p.subscription_id(*id, None)));
                h = mix(h, bit(p.payload_format(true, black_box(Some(0x82)))));
                h = mix(h, bit(p.response_topic(black_box(b"a/+/b"), None)));
                h = mix(h, bit(p.auth_data(black_box(b"x"), None)));
                h = mix(h, bit(p.reason_string(black_box(b"far too long for what is left here"), None)));
                h = mix(wrote(h, k == 0, p.section()), p.fields());
            }
        }
    }
    u64::from(h)
}

/// One response topic of `len` bytes, which is also searched for wildcards.
fn response(len: usize, n: u32) -> u64 {
    let mut b = [0u8; 256];
    let mut h = 1;
    for k in 0..n {
        if let Ok(mut p) = PropertyBuilder::new(&mut b) {
            let answer = p.response_topic(black_box(&LONG[..len]), black_box(Some(0x30)));
            h = mix(h, answer.map_or_else(|e| 2 + e as u32, |()| 1));
            h = mix(wrote(h, k == 0, p.section()), p.fields());
        }
    }
    u64::from(h)
}

pub fn run() {
    row("encode_common", || encodes(LENGTHS_COMMON, reps(500)));
    row("encode_odd", || encodes(LENGTHS_ODD, reps(500)));
    row("publish_out_common", || publishes(PUBS_COMMON, reps(300)));
    row("publish_out_odd", || publishes(PUBS_ODD, reps(200)));
    row("control_out", || control(reps(200)));
    row("control_out_odd", || control_odd(reps(200)));
    row("build_common", || build(reps(300)));
    row("build_odd", || build_odd(reps(100)));
    row("response_8", || response(8, reps(100)));
    row("response_32", || response(32, reps(100)));
    row("response_64", || response(64, reps(100)));
    row("response_200", || response(200, reps(100)));
}
