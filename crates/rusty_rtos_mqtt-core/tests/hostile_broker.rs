//! What a broker may send, chosen at random: the packet deserialisers and the
//! receive loop, which `no_panic.rs` leaves to the scripted differentials.
//!
//! The bodies are built to be NEARLY right. A body of plain random bytes is
//! refused by the first length it carries, and a gate made of those says
//! nothing about the code behind that refusal. So a packet is laid out as a
//! broker would lay it out, from small identifiers and real property
//! identifiers, and then sometimes one byte of it is changed.
//!
//! Two claims are made. Nothing panics. And a stream means the same thing
//! however the transport cuts it up: the same events, the same replies on the
//! wire, the same records and the same verdict, whether it arrives whole or a
//! byte at a time.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use rusty_rtos_mqtt_core::client::{
    AckReply, ClientError, Clock, ConnectionStatus, Event, EventHandler, MqttContext, NoStore,
};
use rusty_rtos_mqtt_core::reader::{Recv, Sent, Transport};
use rusty_rtos_mqtt_core::{
    ClientSettings, Limits, PacketInfo, PublishState, QoS, Record, deserialize_ack,
    deserialize_connack, deserialize_disconnect, deserialize_publish,
};

struct Lcg(u32);

impl Lcg {
    fn next(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.0 >> 8
    }
    fn below(&mut self, n: u32) -> u32 {
        self.next() % n
    }
    fn chance(&mut self, one_in: u32) -> bool {
        self.below(one_in) == 0
    }
    fn bytes(&mut self, most: u32) -> Vec<u8> {
        (0..self.below(most + 1))
            .map(|_| b'a' + self.below(26) as u8)
            .collect()
    }
}

/// Every type a client may receive, with a PUBLISH at each QoS.
const TYPES: [u8; 13] = [
    0x20, 0x30, 0x32, 0x34, 0x3B, 0x40, 0x50, 0x62, 0x70, 0x90, 0xB0, 0xD0, 0xE0,
];

fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A property section, at most 127 bytes: its length byte and its properties,
/// each one that MQTT 5.0 allows in `kind` or, now and then, any at all.
fn properties(rng: &mut Lcg, kind: u8, out: &mut Vec<u8>) {
    let allowed: &[u8] = match kind & 0xF0 {
        0x20 => &[
            0x11, 0x12, 0x13, 0x1F, 0x21, 0x22, 0x24, 0x25, 0x26, 0x27, 0x28,
        ],
        0x30 => &[0x01, 0x02, 0x03, 0x08, 0x09, 0x0B, 0x23, 0x26],
        0xE0 => &[0x1C, 0x1F, 0x26],
        _ => &[0x1F, 0x26],
    };
    let mut section = Vec::new();

    for _ in 0..rng.below(4) {
        let id = if rng.chance(20) {
            rng.below(0x2C) as u8
        } else {
            allowed[rng.below(allowed.len() as u32) as usize]
        };
        section.push(id);

        match id {
            0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2A => {
                section.push(rng.below(2) as u8);
            }
            0x0B => section.push(1 + rng.below(100) as u8),
            0x13 | 0x21 | 0x22 | 0x23 => section.extend_from_slice(&[0, 1 + rng.below(4) as u8]),
            0x02 | 0x11 | 0x18 | 0x27 => section.extend_from_slice(&[0, 1, 0, rng.below(9) as u8]),
            0x26 => {
                string(&mut section, &rng.bytes(4));
                string(&mut section, &rng.bytes(4));
            }
            _ => string(&mut section, &rng.bytes(6)),
        }
    }

    out.push(section.len() as u8);
    out.extend_from_slice(&section);
}

/// One packet's body, laid out as `kind` has it.
fn body(rng: &mut Lcg, kind: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let id = [
        0,
        if rng.chance(20) {
            0
        } else {
            1 + rng.below(4) as u8
        },
    ];

    match kind & 0xF0 {
        0x20 => {
            out.extend_from_slice(&[rng.below(2) as u8, 0]);
            properties(rng, kind, &mut out);
        }
        0x30 => {
            string(&mut out, &rng.bytes(9));
            if kind & 0x06 != 0 {
                out.extend_from_slice(&id);
            }
            properties(rng, kind, &mut out);
            out.extend_from_slice(&rng.bytes(20));
        }
        0x90 | 0xB0 => {
            out.extend_from_slice(&id);
            properties(rng, kind, &mut out);
            for _ in 0..rng.below(4) {
                out.push([0x00, 0x01, 0x02, 0x80, 0x87][rng.below(5) as usize]);
            }
        }
        0xD0 => {}
        0xE0 => {
            out.push([0x00, 0x04, 0x81, 0x8B][rng.below(4) as usize]);
            properties(rng, kind, &mut out);
        }
        _ => {
            out.extend_from_slice(&id);
            if rng.chance(2) {
                out.push([0x00, 0x10, 0x92, 0x97][rng.below(4) as usize]);
                properties(rng, kind, &mut out);
            }
        }
    }

    if rng.chance(8) && !out.is_empty() {
        let at = rng.below(out.len() as u32) as usize;
        out[at] = rng.next() as u8;
    }

    if rng.chance(16) {
        out.truncate(rng.below(out.len() as u32 + 1) as usize);
    }

    out
}

/// Is `part` a piece of `whole`, or nothing?
fn within(part: &[u8], whole: &[u8]) -> bool {
    part.is_empty() || whole.windows(part.len()).any(|window| window == part)
}

#[test]
fn arbitrary_packet_bodies_never_panic_the_deserialisers() {
    let mut rng = Lcg(31);
    let mut accepted = [0usize; 4];

    for _ in 0..200_000 {
        let kind = TYPES[rng.below(TYPES.len() as u32) as usize];
        let body = body(&mut rng, kind);

        // Now and then the claim and the bytes disagree, which is what a
        // caller who measured the packet wrongly would pass.
        let packet = PacketInfo {
            packet_type: if rng.chance(50) {
                rng.next() as u8
            } else {
                kind
            },
            remaining_length: if rng.chance(20) {
                rng.below(400) << rng.below(24)
            } else {
                body.len() as u32
            },
            remaining_data: &body,
        };
        let most = [0, 5, 64, u32::MAX][rng.below(4) as usize];

        if let Ok(ack) = deserialize_ack(
            &packet,
            &Limits {
                max_packet_size: most,
                request_problem_info: rng.chance(2),
            },
        ) {
            accepted[0] += 1;
            assert!(within(ack.reason_codes, &body), "{packet:?}");
            assert!(within(ack.properties, &body), "{packet:?}");
        }

        if deserialize_connack(
            &packet,
            &ClientSettings {
                max_packet_size: most,
                request_response_info: rng.chance(2),
            },
        )
        .is_ok()
        {
            accepted[1] += 1;
        }

        if let Ok(publish) = deserialize_publish(&packet, most, rng.below(5) as u16) {
            accepted[2] += 1;
            // The payload is what is left of what the packet CLAIMED, when the
            // caller handed over more than that.
            let claimed = &body[..packet.remaining_length as usize];
            assert!(claimed.ends_with(publish.payload), "{packet:?}");
            assert!(within(publish.topic_name, &body), "{packet:?}");
            assert!(within(publish.properties, &body), "{packet:?}");
        }

        if let Ok(disconnect) = deserialize_disconnect(&packet, most) {
            accepted[3] += 1;
            assert!(within(disconnect.properties, &body), "{packet:?}");
        }
    }

    // A gate whose every packet is refused is a gate on the first check.
    for (which, count) in ["ack", "connack", "publish", "disconnect"]
        .iter()
        .zip(accepted)
    {
        assert!(count > 1_000, "only {count} accepted by {which}");
    }
}

/// Hands a stream over in pieces of up to `most` bytes, and keeps what the
/// client writes.
struct Wire<'a> {
    stream: &'a [u8],
    most: usize,
    rng: Lcg,
    sent: Vec<u8>,
}

impl Transport for Wire<'_> {
    fn recv(&mut self, into: &mut [u8]) -> Recv {
        let room = self.stream.len().min(into.len()).min(self.most);

        if room == 0 {
            return Recv::Nothing;
        }

        let taken = 1 + self.rng.below(room as u32) as usize;
        let (now, later) = self.stream.split_at(taken);
        into[..taken].copy_from_slice(now);
        self.stream = later;
        Recv::Bytes(taken)
    }

    fn send(&mut self, bytes: &[u8]) -> Sent {
        self.sent.extend_from_slice(bytes);
        Sent::Bytes(bytes.len())
    }
}

/// A clock that stands still, so no keep alive depends on the pieces.
struct Still;

impl Clock for Still {
    fn now_ms(&mut self) -> u32 {
        7
    }
}

#[derive(Default)]
struct Log(Vec<String>);

impl EventHandler for Log {
    fn on_event(&mut self, event: &Event<'_>, _reply: &mut AckReply<'_>) -> bool {
        self.0.push(format!("{event:?}"));
        true
    }
}

/// Everything a session can be seen to have done.
#[derive(Debug, PartialEq)]
struct Outcome {
    events: Vec<String>,
    sent: Vec<u8>,
    outgoing: Vec<Record>,
    incoming: Vec<Record>,
    refused: Option<ClientError>,
}

fn session(stream: &[u8], buffer: usize, most: usize, seed: u32) -> Outcome {
    let mut wire = Wire {
        stream,
        most,
        rng: Lcg(seed),
        sent: Vec::new(),
    };
    let mut log = Log::default();
    let mut network = vec![0u8; buffer];
    let (mut outgoing, mut incoming) = ([Record::default(); 4], [Record::default(); 4]);
    let mut properties = [0u8; 32];
    // One PUBLISH waiting at each step an acknowledgement can move.
    for (slot, (packet_id, qos, state)) in outgoing.iter_mut().zip([
        (1, QoS::AtLeastOnce, PublishState::PubAckPending),
        (2, QoS::ExactlyOnce, PublishState::PubRecPending),
        (3, QoS::ExactlyOnce, PublishState::PubCompPending),
    ]) {
        *slot = Record {
            packet_id,
            qos,
            state,
        };
    }

    let mut client = MqttContext::new(&mut network);
    client.enable_qos(&mut outgoing, &mut incoming, &mut properties);
    client.connect_status = ConnectionStatus::Connected;

    let mut refused = None;

    // A pass a byte, and a few more for what the last byte completed.
    for _ in 0..stream.len() + 4 {
        match client.process_loop(&mut wire, &mut Still, None::<&mut NoStore>, &mut log) {
            Ok(()) | Err(ClientError::NeedMoreBytes | ClientError::NoDataAvailable) => {}
            Err(error) => {
                refused = Some(error);
                break;
            }
        }
    }

    Outcome {
        events: log.0,
        sent: wire.sent,
        outgoing: client.outgoing().to_vec(),
        incoming: client.incoming().to_vec(),
        refused,
    }
}

fn stream(rng: &mut Lcg) -> Vec<u8> {
    let mut stream = Vec::new();

    for _ in 0..1 + rng.below(8) {
        // A CONNACK in mid-session is refused outright and ends the stream, so
        // it is left to the deserialiser's own test.
        let kind = TYPES[1 + rng.below(TYPES.len() as u32 - 1) as usize];
        let body = body(rng, kind);

        stream.push(kind);
        assert!(
            body.len() < 128,
            "a body this long needs a second length byte"
        );
        stream.push(body.len() as u8);
        stream.extend_from_slice(&body);
    }

    stream
}

#[test]
fn a_stream_means_the_same_however_it_is_cut() {
    let mut rng = Lcg(32);
    let (mut handled, mut finished) = (0usize, 0usize);

    for seed in 0..10_000u32 {
        let stream = stream(&mut rng);
        let whole = session(&stream, 1_024, usize::MAX, 0);

        handled += whole.events.len();
        finished += usize::from(whole.refused.is_none());

        for most in [1usize, 3, 16, 1_024] {
            assert_eq!(
                whole,
                session(&stream, 1_024, most, seed),
                "in pieces of up to {most}: {stream:02x?}"
            );
        }
    }

    assert!(
        handled > 4_000,
        "only {handled} packets reached the handler"
    );
    assert!(finished > 800, "only {finished} streams ran to their end");
}

/// Bytes with no shape at all, into buffers too small for most of them.
#[test]
fn an_arbitrary_stream_never_panics_the_receive_loop() {
    let mut rng = Lcg(33);

    for seed in 0..20_000u32 {
        let mut bytes = stream(&mut rng);

        for _ in 0..rng.below(4) {
            let at = rng.below(bytes.len() as u32) as usize;
            bytes[at] = rng.next() as u8;
        }

        let _ = session(&bytes, rng.below(40) as usize, 16, seed);
    }
}
