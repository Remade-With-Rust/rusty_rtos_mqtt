//! Retired-instruction rows for the MQTT client, on rv32imac.
//!
//! Every area has two rows: `_common` is the traffic a device sees all day,
//! `_odd` is the other shape -- long, short, refused, truncated, full tables,
//! many packets in one read. A change is quoted on both.
//!
//! The anchor beside each count mixes every field of every answer, and the
//! first repetition digests every byte of every packet written.
#![no_std]
#![no_main]
use panic_halt as _;
use riscv as _;
mod client_rows;
mod parse_rows;
mod rig;
mod write_rows;
use rig::pass;

/// Mix one word into an anchor. Two instructions, so the anchor does not
/// drown the work it proves.
#[inline(always)]
pub fn mix(h: u32, v: u32) -> u32 {
    (h ^ v).wrapping_mul(0x0100_0193)
}

/// Mix a slice an answer borrowed: its length and its two ends.
#[inline(always)]
pub fn mix_slice(h: u32, s: &[u8]) -> u32 {
    let h = mix(h, s.len() as u32);
    match (s.first(), s.last()) {
        (Some(a), Some(b)) => mix(h, u32::from(*a) | u32::from(*b) << 8),
        _ => h,
    }
}

/// Repetitions of each row's corpus.
pub const fn reps(full: u32) -> u32 {
    if cfg!(feature = "tiny") {
        2
    } else {
        full
    }
}

#[riscv_rt::entry]
fn main() -> ! {
    parse_rows::run();
    write_rows::run();
    client_rows::run();
    pass()
}
