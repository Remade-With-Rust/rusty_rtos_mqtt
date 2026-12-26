//! What arrives: topics, headers, properties, packets, and the records.
use crate::rig::row;
use crate::{mix, mix_slice, reps};
use core::hint::black_box;
use rusty_rtos_mqtt_core::connack::{deserialize_connack, ClientSettings};
use rusty_rtos_mqtt_core::reader::{Recv, Sent, Transport};
use rusty_rtos_mqtt_core::state::{AckType, Cursor, Operation, PublishRecords, QoS, Record};
use rusty_rtos_mqtt_core::validate::{
    validate_connect_properties, validate_publish_ack_properties, validate_publish_properties,
    validate_subscribe_properties, validate_unsubscribe_properties, validate_will_properties,
    ConnectValidation,
};
use rusty_rtos_mqtt_core::{
    decode_variable_length, deserialize_ack, deserialize_disconnect, deserialize_publish, matches,
    process_incoming_packet_type_and_length, read_header, suback_status_codes, Limits, PacketInfo,
    PropertyCursor,
};

// ---- topics --------------------------------------------------------------

const TOPICS_COMMON: &[&[u8]] = &[
    b"home/kitchen/sensor/temperature",
    b"home/garage/door/state",
    b"devices/8f3a21c0/shadow/update/accepted",
    b"devices/8f3a21c0/commands/reboot",
];
const FILTERS_COMMON: &[&[u8]] = &[
    b"home/+/sensor/+",
    b"home/garage/door/state",
    b"devices/8f3a21c0/shadow/#",
    b"devices/8f3a21c0/commands/+",
    b"devices/+/shadow/update/accepted",
];
const TOPICS_ODD: &[&[u8]] = &[
    b"a",
    b"a/",
    b"/finance",
    b"sport",
    b"sport/",
    b"$SYS/broker/load/messages/received",
    b"a/b/c/d/e/f/g",
    b"home//sensor",
    b"a+b/c",
    b"a/#/b",
    b"",
];
const FILTERS_ODD: &[&[u8]] = &[
    b"#",
    b"+",
    b"+/+",
    b"+/finance",
    b"sport/#",
    b"sport/+",
    b"$SYS/broker/+/messages/+",
    b"+/+/+/+/+/+/+",
    b"a+b/c",
    b"a/#",
    b"home/+/sensor",
    b"x/y/z",
];

fn topics(topics: &[&[u8]], filters: &[&[u8]], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for t in black_box(topics) {
            for f in black_box(filters) {
                h = mix(
                    h,
                    match matches(t, f) {
                        Ok(false) => 1,
                        Ok(true) => 2,
                        Err(_) => 3,
                    },
                );
            }
        }
    }
    u64::from(h)
}

/// 200 bytes of topic name; the length rows take their prefix from it.
pub const LONG: &[u8; 200] = b"\
devices/8f3a21c0/building-7/floor-03/room-0311/rack-12/shelf-04/slot-\
09/module-b/channel-2/sensor/temperature/calibrated/celsius/average/o\
ver/the/last/fifteen/minutes/reported/by/the/gateway/of/floor3";

/// One pair, over and over: a filter that is the topic name (`hit`), or the
/// same but for its last character. What a subscription without a wildcard
/// costs by length, which the grids above hold one pair of.
fn topic_whole(len: usize, hit: bool, n: u32) -> u64 {
    let mut filter = *LONG;
    if !hit {
        filter[len - 1] ^= 1;
    }
    let mut h = 1;
    for _ in 0..n {
        let (t, f) = black_box((&LONG[..len], &filter[..len]));
        h = mix(h, matches(t, f).map_or(3, |yes| 1 + u32::from(yes)));
    }
    u64::from(h)
}

// ---- fixed headers -------------------------------------------------------

const HEADERS_COMMON: &[&[u8]] = &[
    &[0x30, 0x2A, 0, 4],
    &[0x32, 0x83, 0x01, 0],
    &[0x40, 0x02, 0, 1],
    &[0xD0, 0x00],
    &[0x90, 0x04, 0, 1],
    &[0x62, 0x02, 0, 1],
    &[0x30, 0xFF, 0x7F, 0],
];
const HEADERS_ODD: &[&[u8]] = &[
    &[0x30, 0xFF, 0xFF, 0xFF, 0x7F],
    &[0x30, 0x80, 0x80, 0x01, 0],
    &[0x30, 0x80, 0x00],
    &[0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
    &[0x30, 0x80],
    &[0x30],
    &[],
    &[0x60, 0x02],
    &[0x82, 0x02],
    &[0x00, 0x00],
];

/// A transport that hands out a script, one read at a time.
struct Script<'a>(&'a [u8]);
impl Transport for Script<'_> {
    fn recv(&mut self, into: &mut [u8]) -> Recv {
        let n = into.len().min(self.0.len());
        let (head, tail) = self.0.split_at(n);
        into[..n].copy_from_slice(head);
        self.0 = tail;
        Recv::Bytes(n)
    }
    fn send(&mut self, bytes: &[u8]) -> Sent {
        Sent::Bytes(bytes.len())
    }
}

fn headers(corpus: &[&[u8]], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for b in black_box(corpus) {
            h = match process_incoming_packet_type_and_length(b, b.len()) {
                Ok(p) => mix(
                    mix(h, p.remaining_length),
                    u32::from(p.packet_type) | (p.header_length as u32) << 8,
                ),
                Err(e) => mix(h, 0x1000 + e as u32),
            };
        }
    }
    u64::from(h)
}

fn header_reads(corpus: &[&[u8]], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for b in black_box(corpus) {
            h = match read_header(&mut Script(b)) {
                Ok(p) => mix(
                    mix(h, p.remaining_length),
                    u32::from(p.packet_type) | (p.header_length as u32) << 8,
                ),
                Err(e) => mix(h, 0x1000 + e as u32),
            };
            h = match decode_variable_length(b.get(1..).unwrap_or(&[])) {
                Ok(v) => mix(h, v),
                Err(_) => mix(h, 0x2000),
            };
        }
    }
    u64::from(h)
}

// ---- property sections ---------------------------------------------------

/// Content type, two user properties, message expiry, topic alias.
const PUB_PROPS: &[u8] = &[
    0x01, 1, 0x02, 0, 0, 0x0E, 0x10, 0x03, 0, 10, b't', b'e', b'x', b't', b'/', b'p', b'l', b'a',
    b'i', b'n', 0x26, 0, 4, b't', b'y', b'p', b'e', 0, 5, b'e', b'v', b'e', b'n', b't', 0x26, 0, 3,
    b's', b'r', b'c', 0, 6, b's', b'e', b'n', b's', b'o', b'r', 0x23, 0, 3,
];
/// Every width there is, and the largest sub-id.
const MIXED_PROPS: &[u8] = &[
    0x0B, 0xFF, 0xFF, 0xFF, 0x7F, 0x0B, 0x05, 0x08, 0, 5, b'r', b'/', b't', b'/', b'1', 0x09, 0, 0,
    0x21, 0, 20, 0x27, 0, 1, 0, 0, 0x24, 1, 0x25, 1, 0x26, 0, 0, 0, 0, 0x13, 0, 60, 0x2A, 0, 0x28, 1,
];
const ACK_PROPS: &[u8] = &[
    0x1F, 0, 5, b'q', b'u', b'o', b't', b'a', 0x26, 0, 1, b'k', 0, 2, b'v', b'x',
];
const TRUNCATED: &[u8] = &[0x26, 0, 4, b'k', b'e', b'y', b'1', 0, 9, b'v'];
const UNKNOWN: &[u8] = &[0x02, 0, 0, 0, 1, 0x7F, 0];

fn cursors(corpus: &[&[u8]], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for s in black_box(corpus) {
            let mut c = PropertyCursor::new(s);
            // Read what the application reads, skip the rest.
            loop {
                let id = match c.next_type() {
                    Ok(id) => id,
                    Err(e) => {
                        h = mix(h, 0x100 + e as u32);
                        break;
                    }
                };
                let step = match id {
                    0x26 => c.user_property().map(|(k, v)| h = mix_slice(mix_slice(h, k), v)),
                    0x03 => c.content_type().map(|v| h = mix_slice(h, v)),
                    0x02 => c.message_expiry().map(|v| h = mix(h, v)),
                    0x23 => c.topic_alias().map(|v| h = mix(h, u32::from(v))),
                    0x0B => c.subscription_id().map(|v| h = mix(h, v)),
                    _ => c.skip(),
                };
                h = mix(h, c.position() as u32);
                if let Err(e) = step {
                    h = mix(h, 0x200 + e as u32);
                    break;
                }
            }
        }
    }
    u64::from(h)
}

const CONNECT_PROPS: &[u8] = &[
    0x11, 0, 0, 0x0E, 0x10, 0x21, 0, 20, 0x27, 0, 0, 4, 0, 0x22, 0, 8, 0x17, 1, 0x19, 0,
];
const SUBSCRIBE_PROPS: &[u8] = &[0x0B, 0x83, 0x01, 0x26, 0, 1, b'k', 0, 1, b'v'];
const USER_PROPS: &[u8] = &[
    0x26, 0, 1, b'k', 0, 1, b'v', 0x26, 0, 2, b'k', b'2', 0, 0, 0x26, 0, 0, 0, 0,
];

fn validators(corpus: &[&[u8]], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for s in black_box(corpus) {
            let code = |r: Result<(), rusty_rtos_mqtt_core::ValidateError>| match r {
                Ok(()) => 1,
                Err(e) => 2 + e as u32,
            };
            let mut alias = None;
            h = mix(h, code(validate_publish_properties(8, s, &mut alias)));
            h = mix(h, u32::from(alias.unwrap_or(0)));
            h = mix(h, code(validate_publish_ack_properties(s)));
            h = mix(h, code(validate_subscribe_properties(true, s)));
            h = mix(h, code(validate_unsubscribe_properties(s)));
            h = mix(h, code(validate_will_properties(s)));
            let mut found = ConnectValidation::default();
            h = mix(h, code(validate_connect_properties(s, &mut found)));
            h = mix(h, found.max_packet_size.unwrap_or(u32::from(found.request_problem_info)));
        }
    }
    u64::from(h)
}

// ---- incoming packets ----------------------------------------------------

const PUBLISH_COMMON: &[(u8, &[u8])] = &[
    // QoS 0, no properties.
    (0x30, b"\x00\x1fhome/kitchen/sensor/temperature\x0021.5"),
    // QoS 1, no properties.
    (0x32, b"\x00\x16home/garage/door/state\x00\x07\x00{\"open\":true}"),
    // QoS 1 with a content type and a user property.
    (0x32, b"\x00\x16home/garage/door/state\x00\x08\x18\x03\x00\x0atext/plain\x26\x00\x02id\x00\x04a1b2open"),
    // QoS 2, message expiry and alias.
    (0x34, b"\x00\x05alarm\x00\x09\x08\x02\x00\x00\x00\x3c\x23\x00\x02fire"),
];
const PUBLISH_ODD: &[(u8, &[u8])] = &[
    (0x3D, b"\x00\x01a\x12\x34\x0f\x0b\xff\xff\xff\x7f\x0b\x01\x08\x00\x01r\x09\x00\x01c"),
    (0x3B, b"\x00\x01a\x12\x34\x00"),
    (0x36, b"\x00\x01a\x12\x34\x00"),
    (0x32, b"\x00\x01a\x00\x00\x00"),
    (0x30, b"\x00\x7fa\x00"),
    (0x30, b"\x00\x03a/b\x7f\x01\x01"),
    (0x30, b"\x00\x03a/b\x02\x01\x02"),
    (0x30, b"\x00\x03a/b\x04\x01\x01\x01\x01"),
    (0x30, b"\x00\x03a/b\x03\x23\x00\x7f"),
    (0x30, b"\x00\x03a/b\x80\x00"),
    (0x30, b"\x00"),
    (0x40, b"\x00\x01"),
    (0x30, b"\x00\x00\x00"),
];

fn publishes(corpus: &[(u8, &[u8])], n: u32) -> u64 {
    let mut h = 1;
    for _ in 0..n {
        for (kind, body) in black_box(corpus) {
            let packet = PacketInfo {
                packet_type: *kind,
                remaining_length: body.len() as u32,
                remaining_data: body,
            };
            h = match deserialize_publish(&packet, 4096, 16) {
                Ok(p) => {
                    let h = mix(h, u32::from(p.packet_id.unwrap_or(0)));
                    let h = mix(h, p.qos as u32 | u32::from(p.dup) << 4 | u32::from(p.retain) << 5);
                    mix_slice(mix_slice(mix_slice(h, p.topic_name), p.properties), p.payload)
                }
                Err(e) => mix(h, 0x100 + e as u32),
            };
        }
    }
    u64::from(h)
}

const ACKS_COMMON: &[(u8, &[u8])] = &[
    (0x40, b"\x00\x07"),
    (0x40, b"\x00\x08\x00"),
    (0x50, b"\x00\x09"),
    (0x62, b"\x00\x09"),
    (0x70, b"\x00\x09\x00\x00"),
    (0x90, b"\x00\x0a\x00\x01\x02"),
    (0xB0, b"\x00\x0b\x00\x00"),
    (0xD0, b""),
];
const ACKS_ODD: &[(u8, &[u8])] = &[
    (0x40, b"\x00\x07\x97\x10\x1f\x00\x05quota\x26\x00\x01k\x00\x02vx"),
    (0x62, b"\x00\x07\x92\x00"),
    (0x40, b"\x00\x07\x01"),
    (0x40, b"\x00\x00"),
    (0x40, b"\x00"),
    (0x40, b"\x00\x07\x00\x01"),
    (0x90, b"\x00\x0a\x07\x26\x00\x01k\x00\x01v\x00\x01\x02\x80\x87\x8f\x97\x9e\xa1\xa2\x00\x01\x02\x02\x02"),
    (0x90, b"\x00\x0a\x00\x01\x02\x05"),
    (0x90, b"\x00\x0a\x7f\x01"),
    (0xD0, b"\x00"),
    (0x20, b"\x00\x00\x00"),
    (0xF0, b"\x00\x00"),
    (0xE0, b""),
    (0xE0, b"\x00\x00"),
    (0xE0, b"\x8b\x06\x1f\x00\x03bye"),
];

fn acks(corpus: &[(u8, &[u8])], n: u32) -> u64 {
    let limits = Limits {
        max_packet_size: 4096,
        request_problem_info: true,
    };
    let mut h = 1;
    for _ in 0..n {
        for (kind, body) in black_box(corpus) {
            let packet = PacketInfo {
                packet_type: *kind,
                remaining_length: body.len() as u32,
                remaining_data: body,
            };
            if *kind == 0xE0 {
                h = match deserialize_disconnect(&packet, 4096) {
                    Ok(d) => mix_slice(
                        mix(h, d.reason_code.map_or(0x100, u32::from)),
                        d.properties,
                    ),
                    Err(e) => mix(h, 0x200 + e as u32),
                };
                continue;
            }
            h = match deserialize_ack(&packet, &limits) {
                Ok(a) => {
                    let h = mix(h, u32::from(a.packet_id.unwrap_or(0)));
                    mix_slice(mix_slice(h, a.reason_codes), a.properties)
                }
                Err(e) => mix(h, 0x100 + e as u32),
            };
            if *kind == 0x90 {
                h = match suback_status_codes(&packet) {
                    Ok(codes) => mix_slice(h, codes),
                    Err(e) => mix(h, 0x300 + e as u32),
                };
            }
        }
    }
    u64::from(h)
}

const CONNACKS: &[&[u8]] = &[
    b"\x00\x00\x00",
    b"\x01\x00\x0b\x21\x00\x14\x27\x00\x01\x00\x00\x22\x00\x08",
    b"\x00\x00\x30\x12\x00\x08auto-123\x21\x00\x0a\x24\x01\x25\x01\x27\x00\x02\x00\x00\x22\x00\x10\x28\x01\x29\x01\x2a\x01\x13\x00\x3c\x11\x00\x00\x0e\x10\x26\x00\x01a\x00\x01b",
    b"\x00\x87\x00",
    b"\x01\x87\x00",
    b"\x00\x00\x04\x24\x01\x24\x01",
    b"\x00\x00\x03\x21\x00\x00",
];

fn connacks(n: u32) -> u64 {
    let client = ClientSettings {
        max_packet_size: 4096,
        request_response_info: true,
    };
    let mut h = 1;
    for _ in 0..n {
        for body in black_box(CONNACKS) {
            let packet = PacketInfo {
                packet_type: 0x20,
                remaining_length: body.len() as u32,
                remaining_data: body,
            };
            h = match deserialize_connack(&packet, &client) {
                Ok(c) => {
                    let s = c.server;
                    let h = mix(h, u32::from(c.session_present) << 8 | u32::from(c.reason_code));
                    let h = mix(mix(h, c.fields_present), s.session_expiry);
                    let h = mix(mix(h, s.max_packet_size), u32::from(s.receive_max));
                    let h = mix(h, u32::from(s.topic_alias_max) << 16 | u32::from(s.keep_alive));
                    let h = mix(h, u32::from(s.max_qos) << 4 | u32::from(s.retain_available));
                    let h = mix(h, u32::from(s.wildcard_available) << 4 | u32::from(s.shared_available));
                    mix_slice(mix(h, u32::from(s.subscription_id_available)), c.properties)
                }
                Err(e) => mix(h, 0x100 + e as u32),
            };
        }
    }
    u64::from(h)
}

// ---- the publish records -------------------------------------------------

fn digest(mut h: u32, records: &[Record]) -> u32 {
    for r in records {
        h = mix(h, u32::from(r.packet_id) << 8 | (r.qos as u32) << 4 | r.state as u32);
    }
    h
}

/// Handshakes that complete: at most `depth` in flight, `slots` records.
fn handshakes(slots: usize, depth: u16, n: u32) -> u64 {
    let (mut o, mut i) = ([Record::default(); 32], [Record::default(); 32]);
    let mut r = PublishRecords::new(&mut o[..slots], &mut i[..slots]);
    let mut h = 1u32;
    let mut id = 1u16;
    let code = |x: Result<rusty_rtos_mqtt_core::PublishState, _>| match x {
        Ok(s) => s as u32,
        Err(e) => 0x20 + e as u32,
    };
    use Operation::{Receive, Send};
    for _ in 0..n {
        let first = id;
        for k in 0..depth {
            let qos = if k & 3 == 3 { QoS::ExactlyOnce } else { QoS::AtLeastOnce };
            h = mix(h, u32::from(r.reserve(black_box(id), qos).is_ok()));
            h = mix(h, code(r.update_publish(black_box(id), Send, qos)));
            h = mix(h, code(r.update_publish(black_box(id), Receive, qos)));
            id += 1;
        }
        h = digest(digest(h, r.outgoing()), r.incoming());
        for k in 0..depth {
            let id = black_box(first + k);
            if k & 3 == 3 {
                h = mix(h, code(r.update_ack(id, AckType::PubRec, Send)));
                h = mix(h, code(r.update_ack(id, AckType::PubRec, Receive)));
                h = mix(h, code(r.update_ack(id, AckType::PubRel, Send)));
                h = mix(h, code(r.update_ack(id, AckType::PubRel, Receive)));
                h = mix(h, code(r.update_ack(id, AckType::PubComp, Send)));
                h = mix(h, code(r.update_ack(id, AckType::PubComp, Receive)));
            } else {
                h = mix(h, code(r.update_ack(id, AckType::PubAck, Send)));
                h = mix(h, code(r.update_ack(id, AckType::PubAck, Receive)));
            }
        }
        if id > 50_000 {
            id = 1;
        }
    }
    u64::from(h)
}

/// A full table: collisions, no memory, holes to compact, the resend walk,
/// acks for ids nobody holds.
fn full_table(n: u32) -> u64 {
    let (mut o, mut i) = ([Record::default(); 24], [Record::default(); 24]);
    let mut h = 1u32;
    use Operation::{Receive, Send};
    for _ in 0..n {
        let mut r = PublishRecords::new(&mut o, &mut i);
        for id in 1..=26u16 {
            let id = black_box(id);
            let qos = if id & 1 == 0 { QoS::AtLeastOnce } else { QoS::ExactlyOnce };
            h = mix(h, r.reserve(id, qos).map_or_else(|e| 0x20 + e as u32, |()| 1));
            h = mix(h, r.update_publish(id, Send, qos).map_or_else(|e| 0x20 + e as u32, |s| s as u32));
        }
        // Collide, ack every other one, answer for a stranger.
        h = mix(h, r.reserve(black_box(24), QoS::AtLeastOnce).map_or_else(|e| 0x20 + e as u32, |()| 1));
        for id in (2..=12u16).step_by(2) {
            h = mix(h, r.update_ack(black_box(id), AckType::PubAck, Receive).map_or(0x20, |s| s as u32));
        }
        h = mix(h, r.update_ack(black_box(999), AckType::PubAck, Receive).map_or(0x21, |s| s as u32));
        h = mix(h, r.update_ack(black_box(3), AckType::PubRec, Receive).map_or(0x20, |s| s as u32));
        // The table is full at the top and holed below, so this compacts.
        h = mix(h, r.reserve(black_box(40), QoS::AtLeastOnce).map_or(0x20, |()| 1));
        h = mix(h, u32::from(r.remove(black_box(24)).is_ok()));
        let mut cursor = Cursor::new();
        while let Some(id) = r.publish_to_resend(&mut cursor) {
            h = mix(h, u32::from(id));
        }
        let mut cursor = Cursor::new();
        while let Some(id) = r.pubrel_to_resend(&mut cursor) {
            h = mix(h, 0x1000 + u32::from(id));
        }
        h = digest(h, r.outgoing());
    }
    u64::from(h)
}

pub fn run() {
    row("topic_common", || topics(TOPICS_COMMON, FILTERS_COMMON, reps(100)));
    row("topic_odd", || topics(TOPICS_ODD, FILTERS_ODD, reps(50)));
    row("topic_hit_6", || topic_whole(6, true, reps(100)));
    row("topic_hit_22", || topic_whole(22, true, reps(100)));
    row("topic_hit_40", || topic_whole(40, true, reps(100)));
    row("topic_hit_200", || topic_whole(200, true, reps(100)));
    row("topic_near_6", || topic_whole(6, false, reps(100)));
    row("topic_near_40", || topic_whole(40, false, reps(100)));
    row("header_common", || headers(HEADERS_COMMON, reps(500)));
    row("header_odd", || headers(HEADERS_ODD, reps(500)));
    row("varint_common", || header_reads(HEADERS_COMMON, reps(300)));
    row("varint_odd", || header_reads(HEADERS_ODD, reps(300)));
    row("cursor_common", || cursors(&[PUB_PROPS, ACK_PROPS], reps(300)));
    row("cursor_odd", || cursors(&[MIXED_PROPS, TRUNCATED, UNKNOWN, &[]], reps(300)));
    row("validate_common", || {
        validators(&[PUB_PROPS, CONNECT_PROPS, SUBSCRIBE_PROPS, USER_PROPS], reps(100))
    });
    row("validate_odd", || {
        validators(&[MIXED_PROPS, TRUNCATED, UNKNOWN, ACK_PROPS, &[]], reps(100))
    });
    row("publish_in_common", || publishes(PUBLISH_COMMON, reps(300)));
    row("publish_in_odd", || publishes(PUBLISH_ODD, reps(200)));
    row("ack_in_common", || acks(ACKS_COMMON, reps(300)));
    row("ack_in_odd", || acks(ACKS_ODD, reps(200)));
    row("connack_in", || connacks(reps(150)));
    row("state_common", || handshakes(8, 4, reps(300)));
    row("state_deep", || handshakes(32, 24, reps(20)));
    row("state_full", || full_table(reps(40)));
}
