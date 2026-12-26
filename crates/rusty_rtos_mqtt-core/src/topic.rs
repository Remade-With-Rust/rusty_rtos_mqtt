//! Does this topic name match that topic filter?
//!
//! The first slice of `core_mqtt.c`, and the part of it that needs no
//! connection. A client that subscribes to `sport/+` and then receives a
//! PUBLISH for `sport/tennis` has to decide which of its callbacks the message
//! belongs to, and this is that decision.
//!
//! # A divergence from MQTT 5.0, and a narrow one
//!
//! **A filter whose last level is `+` does not match a topic whose last level
//! is empty, once an earlier `+` has been used.**
//!
//! ```text
//! a/    against  a/+     matches
//! a/    against  +/+     does NOT match
//! /     against  +/+     does NOT match
//! a//   against  a/+/+   does NOT match
//! ```
//!
//! §4.7.1.3 makes `+` match exactly one level, and §4.7.3 makes an empty level
//! a legal one — the specification's own example has `sport/+` matching
//! `sport/`, which this does get right. The first `+` moves the filter index by
//! a different amount from the name index, and the end-of-name special case
//! that rescues a trailing `+` is written in terms of the filter index, so once
//! the two have diverged it no longer fires.
//!
//! A client subscribed to `+/+` silently never receives messages published to
//! `a/`. Transcribed as it stands, pinned by
//! [`tests`](self), and written up in `kairos-upstream/drafts/`.
//!
//! # Why the differential prints a grid
//!
//! Every other sweep in this package walks one byte over its 256 values.
//! Matching takes two **strings**, so the sweep is the same idea one dimension
//! up: every string over `{a, /, +}` up to length three, 39 of them, as a
//! 39 × 39 matrix of which filter matches which topic. A grid is to a string
//! algorithm what a printed accepted set is to a table — the defect above is a
//! **column pattern** in it, not a line you have to already suspect.
//!
//! Then the same over `{a, b, /, +, #, $}` to length four: 2,414,916 pairs,
//! digested.

use crate::ack::{AckError, PacketInfo};
use crate::header::{REMAINING_LENGTH_INVALID, packet};
use crate::property::decode_variable_length;

/// Why a match could not be decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicError {
    /// `MQTTBadParameter`: an empty topic name or filter, or one longer than
    /// 65,535 bytes.
    BadParameter,
}

/// `MQTT_MatchTopic`: does `topic` match `filter`?
///
/// # Errors
///
/// [`TopicError::BadParameter`] if either side is empty or longer than 65,535
/// bytes. The C also refuses null pointers and a null out-parameter; a `&[u8]`
/// and a return value cannot be null.
pub fn matches(topic: &[u8], filter: &[u8]) -> Result<bool, TopicError> {
    if topic.is_empty() || filter.is_empty() {
        return Err(TopicError::BadParameter);
    }

    if u16::try_from(topic.len()).is_err() || u16::try_from(filter.len()).is_err() {
        return Err(TopicError::BadParameter);
    }

    // §4.7.2: a topic beginning with `$` is not matched by a filter beginning
    // with a wildcard, so `$SYS/broker` is invisible to `#`.
    let filter_starts_with_wildcard = matches!(filter.first().copied(), Some(b'+') | Some(b'#'));

    if topic.first().copied() == Some(b'$') && filter_starts_with_wildcard {
        return Ok(false);
    }

    Ok(match_filter(topic, filter))
}

/// The topic name has run out and `rest` is what is left of the filter, `last`
/// being the character of both that was just agreed on. Either the filter ran
/// out too, or it is one of `matchEndWildcardsSpecialCases`: the two shapes
/// where a filter that has run on past the end of the topic name still matches.
fn match_end(last: u8, rest: &[u8]) -> bool {
    match rest {
        [] => true,
        // `sport/` against `sport/+` or `sport/#`.
        [b'+' | b'#'] => last == b'/',
        // `sport` against `sport/#`: the multi-level wildcard stands for the
        // parent level as well as its children.
        [b'/', b'#'] => true,
        _ => false,
    }
}

/// What [`match_wildcards`] decided, and whether the walk should stop.
struct Step {
    stop: bool,
    matched: bool,
    name_index: usize,
    filter_index: usize,
}

/// `matchWildcards`: the filter character under the cursor is not the topic's,
/// so it is a wildcard or it is a mismatch.
fn match_wildcards(topic: &[u8], filter: &[u8], name_index: usize, filter_index: usize) -> Step {
    let mut name = name_index;

    // A wildcard is only a wildcard at the start of a filter or after a `/`.
    // `a+/b` has a literal `+` in it.
    let valid_here =
        filter_index == 0 || filter.get(filter_index.wrapping_sub(1)).copied() == Some(b'/');

    let here = filter.get(filter_index).copied();

    if here == Some(b'+') && valid_here {
        // Walk the topic to the end of this level.
        let mut next_level_in_topic = false;

        while name < topic.len() {
            if topic.get(name).copied() == Some(b'/') {
                next_level_in_topic = true;
                break;
            }

            name = name.wrapping_add(1);
        }

        let next_level_in_filter = filter_index < filter.len().wrapping_sub(1)
            && filter.get(filter_index.wrapping_add(1)).copied() == Some(b'/');

        if next_level_in_topic && !next_level_in_filter {
            // The topic has more levels and the filter has run out.
            return Step {
                stop: true,
                matched: false,
                name_index: name,
                filter_index,
            };
        }

        if next_level_in_topic {
            // Both go on. The name index already sits on the separator, so
            // only the filter index needs moving -- and THIS is where the two
            // indices stop moving together, which is the defect in the module
            // note: `match_end` asks about what is left of the FILTER, and it is
            // only asked when a character of the two has just agreed.
            return Step {
                stop: false,
                matched: false,
                name_index: name,
                filter_index: filter_index.wrapping_add(1),
            };
        }

        // The loop ran off the end of the topic name, so step back to its last
        // character. The C spells this `nameIndex -= 1U` with a Coverity
        // annotation for the underflow it cannot reach: the loop body runs at
        // least once whenever `topicNameLength != 0`, which its caller asserts.
        return Step {
            stop: false,
            matched: false,
            name_index: name.saturating_sub(1),
            filter_index,
        };
    }

    // `#` takes everything that is left, and must be the filter's last
    // character.
    if here == Some(b'#') && filter_index == filter.len().wrapping_sub(1) && valid_here {
        return Step {
            stop: true,
            matched: true,
            name_index: name,
            filter_index,
        };
    }

    Step {
        stop: true,
        matched: false,
        name_index: name,
        filter_index,
    }
}

/// `matchTopicFilter`: walk the two strings together.
fn match_filter(topic: &[u8], filter: &[u8]) -> bool {
    let mut name_index = 0usize;

    if topic.first() == filter.first() {
        // The start the two share, four characters a pass, which is all there
        // is to a filter without a wildcard. A character of both moves both
        // indices whatever it is, so the walk below would do the same with it.
        let (mut name, mut want) = (topic, filter);
        let mut last = 0;

        while let ([a, b, c, d, name_rest @ ..], [e, f, g, h, want_rest @ ..]) = (name, want) {
            if a != e || b != f || c != g || d != h {
                break;
            }

            last = *d;
            (name, want) = (name_rest, want_rest);
        }

        if name.is_empty() {
            return match_end(last, want);
        }

        name_index = topic.len().wrapping_sub(name.len());
    } else if !matches!(filter.first(), Some(b'+' | b'#')) {
        // They part at the first character and it is no wildcard.
        return false;
    }

    let mut filter_index = name_index;

    while let (Some(name), Some(want)) = (topic.get(name_index), filter.get(filter_index)) {
        if name == want {
            name_index = name_index.wrapping_add(1);
            filter_index = filter_index.wrapping_add(1);

            if name_index == topic.len() {
                return match_end(*name, filter.get(filter_index..).unwrap_or_default());
            }
        } else {
            let step = match_wildcards(topic, filter, name_index, filter_index);

            if step.stop {
                return step.matched;
            }

            name_index = step.name_index.wrapping_add(1);
            filter_index = step.filter_index.wrapping_add(1);
        }
    }

    // Both ran out together, which is how `sport/+` matches `sport/hockey`.
    name_index == topic.len() && filter_index == filter.len()
}

/// `MQTT_GetSubAckStatusCodes`: the reason codes in a SUBACK, without
/// deserializing it.
///
/// One code per topic filter the SUBSCRIBE carried, in the same order.
///
/// # Errors
///
/// [`AckError::BadParameter`] if the packet is not a SUBACK, is shorter than
/// four bytes, or claims a remaining length at or above
/// [`REMAINING_LENGTH_INVALID`]; [`AckError::BadResponse`] if its property
/// length is malformed.
pub fn suback_status_codes<'a>(packet: &PacketInfo<'a>) -> Result<&'a [u8], AckError> {
    status_codes(packet, packet::SUBACK)
}

/// `MQTT_GetUnsubAckStatusCodes`: the same, for an UNSUBACK.
///
/// # Errors
///
/// As [`suback_status_codes`], for an UNSUBACK.
pub fn unsuback_status_codes<'a>(packet: &PacketInfo<'a>) -> Result<&'a [u8], AckError> {
    status_codes(packet, packet::UNSUBACK)
}

fn status_codes<'a>(packet: &PacketInfo<'a>, expected: u8) -> Result<&'a [u8], AckError> {
    if packet.packet_type != expected {
        return Err(AckError::BadParameter);
    }

    // Two bytes of packet identifier, at least one byte of property length and
    // at least one reason code.
    if packet.remaining_length < 4 || packet.remaining_length >= REMAINING_LENGTH_INVALID {
        return Err(AckError::BadParameter);
    }

    let Some(after_id) = packet.remaining_data.get(2..) else {
        return Err(AckError::BadParameter);
    };

    // The C's `decodeSubackPropertyLength` answers with the property length
    // AND the bytes that encoded it folded together, which is why its caller
    // adds one number where two are needed.
    let value = decode_variable_length(after_id).map_err(|_| AckError::BadResponse)?;
    let width = crate::header::variable_length_encoded_size(value) as usize;
    let skip = width.saturating_add(value as usize);

    let Some(codes) = after_id.get(skip..) else {
        return Err(AckError::BadResponse);
    };

    Ok(codes)
}

/// `MQTT_Status_strerror`: the name of a status.
///
/// This crate has no single status enumeration — each module carries the
/// errors its own functions can produce, which is why a caller never has to
/// match on a variant that cannot happen there. So this takes the **C's**
/// enumerator value, and exists because it is a table the library defines and
/// a differential can compare.
///
/// One entry is missing in the C: `12`, `MQTTEndOfProperties`, which
/// `MQTT_GetNextPropertyType` returns at the end of every property walk, prints
/// as `Invalid MQTT Status code`. Transcribed, and in `kairos-upstream/drafts/`.
#[must_use]
pub const fn status_name(code: u8) -> &'static str {
    match code {
        0 => "MQTTSuccess",
        1 => "MQTTBadParameter",
        2 => "MQTTNoMemory",
        3 => "MQTTSendFailed",
        4 => "MQTTRecvFailed",
        5 => "MQTTBadResponse",
        6 => "MQTTServerRefused",
        7 => "MQTTNoDataAvailable",
        8 => "MQTTIllegalState",
        9 => "MQTTStateCollision",
        10 => "MQTTKeepAliveTimeout",
        11 => "MQTTNeedMoreBytes",
        // 12 is MQTTEndOfProperties, and the C has no case for it.
        13 => "MQTTStatusConnected",
        14 => "MQTTStatusNotConnected",
        15 => "MQTTStatusDisconnectPending",
        16 => "MQTTPublishStoreFailed",
        17 => "MQTTPublishRetrieveFailed",
        _ => "Invalid MQTT Status code",
    }
}

/// `MQTT_GetPacketTypeString`: the name of a packet type byte.
///
/// **PUBLISH is matched on its nibble and everything else on the whole byte**,
/// and both halves of that are right. A PUBLISH's low nibble carries its QoS,
/// DUP and RETAIN flags, so all sixteen of `0x30`..`0x3F` are PUBLISHes; a
/// PUBREL's low nibble is reserved and must be `0x2`, so `0x60` is not a
/// PUBREL but a malformed packet. Three types are like that, and the table is
/// right about all three.
///
/// The asymmetry is easy to transcribe wrongly in the safe-looking direction —
/// matching everything on the whole byte — and the 256-value sweep is what
/// caught exactly that here.
#[must_use]
pub const fn packet_type_name(packet_type: u8) -> &'static str {
    // The flags live in the low nibble, so every one of 0x30..0x3F is one.
    if packet_type & 0xF0 == packet::PUBLISH {
        return "PUBLISH";
    }

    match packet_type {
        packet::CONNECT => "CONNECT",
        packet::CONNACK => "CONNACK",
        packet::PUBACK => "PUBACK",
        packet::PUBREC => "PUBREC",
        packet::PUBREL => "PUBREL",
        packet::PUBCOMP => "PUBCOMP",
        packet::SUBSCRIBE => "SUBSCRIBE",
        packet::SUBACK => "SUBACK",
        packet::UNSUBSCRIBE => "UNSUBSCRIBE",
        packet::UNSUBACK => "UNSUBACK",
        packet::PINGREQ => "PINGREQ",
        packet::PINGRESP => "PINGRESP",
        packet::DISCONNECT => "DISCONNECT",
        packet::AUTH => "AUTH",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    /// A trailing `+` stops matching an empty last level once an earlier `+`
    /// has been used.
    ///
    /// The specification's own example — `sport/+` against `sport/` — works,
    /// which is what makes this a defect rather than a design. A client
    /// subscribed to `+/+` never receives a message published to `a/`.
    /// Transcribed; drafted for upstream.
    #[test]
    fn a_trailing_plus_loses_the_empty_last_level_after_an_earlier_plus() {
        // The specification's example, and it works.
        assert_eq!(matches(b"sport/", b"sport/+"), Ok(true));
        assert_eq!(matches(b"a/", b"a/+"), Ok(true));

        // The same topic, one `+` earlier in the filter, and it stops.
        assert_eq!(
            matches(b"a/", b"+/+"),
            Ok(false),
            "the matcher now handles an empty last level after a wildcard"
        );
        assert_eq!(matches(b"/", b"+/+"), Ok(false));
        assert_eq!(matches(b"//", b"+/+/+"), Ok(false));
        assert_eq!(matches(b"a//", b"a/+/+"), Ok(false));

        // And it is specifically the EMPTY last level: a non-empty one is
        // fine, so the filter and the topic are not the problem.
        assert_eq!(matches(b"/a", b"+/+"), Ok(true));
        assert_eq!(matches(b"a/b", b"+/+"), Ok(true));
        assert_eq!(matches(b"/finance", b"+/+"), Ok(true));
    }

    /// A topic name matches itself, with no exact-match test in front.
    ///
    /// The C compares the two strings whole before it walks them. That is worth
    /// knowing about rather than guessing, because it looks like the only
    /// reason a filter containing a literal `+` matches a topic containing one
    /// — and it is not so.
    ///
    /// Every string over `{a, /, +, #, $}` up to length four is its own topic
    /// name and its own filter, and the walk matches all of them without help.
    /// So the comparison is an optimisation there. Here the walk's own run of
    /// equal characters does its work, and is not wasted when they part.
    #[test]
    fn a_name_matches_itself_without_an_exact_match_first() {
        let alphabet = *b"a/+#$";
        let mut checked = 0usize;

        for length in 1..=4usize {
            let total = alphabet.len().pow(length as u32);

            for i in 0..total {
                let mut value = i;
                let mut word = vec![0u8; length];

                for position in 0..length {
                    word[length - 1 - position] = alphabet[value % alphabet.len()];
                    value /= alphabet.len();
                }

                assert_eq!(
                    matches(&word, &word),
                    Ok(true),
                    "{:?} does not match itself",
                    String::from_utf8_lossy(&word)
                );

                checked += 1;
            }
        }

        assert_eq!(checked, 5 + 25 + 125 + 625);
    }

    /// §4.7.2: a `$` topic is invisible to a filter that starts with a
    /// wildcard.
    #[test]
    fn a_dollar_topic_hides_from_a_leading_wildcard() {
        assert_eq!(matches(b"$SYS/broker", b"#"), Ok(false));
        assert_eq!(matches(b"$SYS/broker", b"+/broker"), Ok(false));

        // Named explicitly, it is visible.
        assert_eq!(matches(b"$SYS/broker", b"$SYS/#"), Ok(true));
        assert_eq!(matches(b"$SYS/broker", b"$SYS/+"), Ok(true));

        // And only at the START of the topic.
        assert_eq!(matches(b"a$b", b"#"), Ok(true));
    }

    /// The C's walk, one character at a time from the start of both.
    fn a_character_at_a_time(topic: &[u8], filter: &[u8]) -> bool {
        let (mut name_index, mut filter_index) = (0usize, 0usize);

        while name_index < topic.len() && filter_index < filter.len() {
            if topic[name_index] == filter[filter_index] {
                name_index += 1;
                filter_index += 1;

                if name_index == topic.len() {
                    return match_end(topic[name_index - 1], &filter[filter_index..]);
                }
            } else {
                let step = match_wildcards(topic, filter, name_index, filter_index);

                if step.stop {
                    return step.matched;
                }

                name_index = step.name_index + 1;
                filter_index = step.filter_index + 1;
            }
        }

        name_index == topic.len() && filter_index == filter.len()
    }

    /// Four characters a pass is a way of walking, not a rule.
    ///
    /// Every pair of strings over `{a, /, +, #}` up to length three, behind
    /// shared starts of every length from nothing to nine, so the two part, or
    /// one of them ends, at every place in a pass and in every pass.
    #[test]
    fn the_run_of_equal_characters_changes_no_answer() {
        let mut tails = vec![Vec::new()];
        let mut from = 0;

        for _ in 0..3 {
            let until = tails.len();

            for tail in from..until {
                for byte in *b"a/+#" {
                    let mut longer = tails[tail].clone();
                    longer.push(byte);
                    tails.push(longer);
                }
            }

            from = until;
        }

        assert_eq!(tails.len(), 85);

        let mut matched = 0usize;

        for start in [&b"aa/a/+/#/"[..], b"/+/a#aa//", b"+/a/aaa/a"] {
            for shared in 0..=start.len() {
                for name_tail in &tails {
                    for filter_tail in &tails {
                        let topic = [&start[..shared], name_tail].concat();
                        let filter = [&start[..shared], filter_tail].concat();

                        if topic.is_empty() || filter.is_empty() {
                            continue;
                        }

                        let answer = a_character_at_a_time(&topic, &filter);

                        assert_eq!(
                            matches(&topic, &filter),
                            Ok(answer),
                            "{} against {}",
                            String::from_utf8_lossy(&topic),
                            String::from_utf8_lossy(&filter)
                        );

                        matched += usize::from(answer);
                    }
                }
            }
        }

        assert!(matched > 3_000, "only {matched} pairs matched");
    }

    /// A wildcard character is only a wildcard where a wildcard may be.
    ///
    /// `a+/b` contains a literal `+`, because a wildcard must start a filter or
    /// follow a `/`. Such a filter matches the one name that is the same string.
    #[test]
    fn a_wildcard_out_of_position_is_an_ordinary_character() {
        assert_eq!(matches(b"sport+", b"sport+"), Ok(true));
        assert_eq!(matches(b"sportx", b"sport+"), Ok(false));
        assert_eq!(matches(b"sport#", b"sport#"), Ok(true));
        assert_eq!(matches(b"sportx", b"sport#"), Ok(false));
        assert_eq!(matches(b"a/b", b"a+/b"), Ok(false));
        assert_eq!(matches(b"a/b", b"+a/b"), Ok(false));

        // `#` must also be LAST.
        assert_eq!(matches(b"a/b", b"#/b"), Ok(false));
        assert_eq!(matches(b"a/b", b"a/#/b"), Ok(false));
    }

    /// An empty topic or filter is refused, not answered.
    ///
    /// "No match" and "you asked a question I cannot answer" are different, and
    /// a caller that conflated them would treat a bad subscription as a topic
    /// that simply did not match.
    #[test]
    fn an_empty_side_is_refused_rather_than_unmatched() {
        assert_eq!(matches(b"", b"a"), Err(TopicError::BadParameter));
        assert_eq!(matches(b"a", b""), Err(TopicError::BadParameter));
        assert_eq!(matches(b"", b""), Err(TopicError::BadParameter));

        // And the 16-bit bound the C checks, which no plausible topic reaches.
        let huge = vec![b'a'; 65_536];
        assert_eq!(matches(&huge, b"a"), Err(TopicError::BadParameter));
        assert_eq!(matches(b"a", &huge), Err(TopicError::BadParameter));

        // One byte below it is fine, so the bound is the length and not the
        // size of the allocation.
        let big = vec![b'a'; 65_535];
        assert_eq!(matches(&big, b"#"), Ok(true));
    }

    /// The status table is missing the status a property walk ends with.
    #[test]
    fn the_status_table_has_a_hole_where_end_of_properties_should_be() {
        assert_eq!(status_name(11), "MQTTNeedMoreBytes");
        assert_eq!(
            status_name(12),
            "Invalid MQTT Status code",
            "the C has grown a name for MQTTEndOfProperties"
        );
        assert_eq!(status_name(13), "MQTTStatusConnected");
        assert_eq!(status_name(17), "MQTTPublishRetrieveFailed");
        assert_eq!(status_name(18), "Invalid MQTT Status code");
    }

    /// PUBLISH is named by its nibble; everything else by its whole byte.
    ///
    /// This one was transcribed wrongly first time — every type on the whole
    /// byte, which is the tidier-looking rule — and the 256-value digest is
    /// what caught it. The flags in a PUBLISH's low nibble are the reason, and
    /// a reserved bit in three other types is the reason for the other half.
    #[test]
    fn publish_is_named_by_its_nibble_and_the_rest_by_their_whole_byte() {
        for flags in 0..=0x0Fu8 {
            assert_eq!(
                packet_type_name(0x30 | flags),
                "PUBLISH",
                "a PUBLISH with flags {flags:#x} lost its name"
            );
        }

        assert_eq!(packet_type_name(0x60), "UNKNOWN");
        assert_eq!(packet_type_name(0x62), "PUBREL");
        assert_eq!(packet_type_name(0x80), "UNKNOWN");
        assert_eq!(packet_type_name(0x82), "SUBSCRIBE");
        assert_eq!(packet_type_name(0xA0), "UNKNOWN");
        assert_eq!(packet_type_name(0xA2), "UNSUBSCRIBE");

        // Which agrees with what the fixed header accepts: `0x60` is a PUBREL
        // with its reserved bit clear, and neither of them will have it.
        assert!(!crate::header::incoming_packet_valid(0x60));
        assert!(crate::header::incoming_packet_valid(0x62));
    }
}
