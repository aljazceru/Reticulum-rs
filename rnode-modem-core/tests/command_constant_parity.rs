//! Parity between the modem core's command bytes and the host interface's.
//!
//! `rnode-modem-core/src/protocol.rs` carried the comment *"Command bytes —
//! asserted equal to the host-side constants in `tests/host_parity.rs` so the
//! two sides can never drift."* No such assertion existed. `CMD_STAT_PHYPRM` was
//! `0x2C` in the core and `0x26` in the host (and `0x26` upstream, per
//! `markqvist/RNode_Firmware` `Framing.h:46`), and every test passed.
//!
//! The existing tests in `host_parity.rs` compare *frame bytes* for three
//! hand-picked commands. That proves the framing function agrees with itself; it
//! cannot prove two constants declared in different modules agree, because
//! neither is necessarily in the sample.
//!
//! This file closes that seam mechanically: it parses both source files at test
//! time, takes the intersection of their command constants, and fails on any
//! pair that disagrees — including constants added after this file was written.

use std::collections::BTreeMap;

const CORE_SRC: &str = include_str!("../src/protocol.rs");
const HOST_SRC: &str = include_str!("../../src/iface/rnode.rs");

/// Values transcribed from `markqvist/RNode_Firmware` @ `56775c51`, `Framing.h`.
/// This is the external authority — the two Rust modules must both match it.
const UPSTREAM: &[(&str, u8)] = &[
    ("CMD_DATA", 0x00),
    ("CMD_FREQUENCY", 0x01),
    ("CMD_BANDWIDTH", 0x02),
    ("CMD_TXPOWER", 0x03),
    ("CMD_SF", 0x04),
    ("CMD_CR", 0x05),
    ("CMD_RADIO_STATE", 0x06),
    ("CMD_RADIO_LOCK", 0x07),
    ("CMD_DETECT", 0x08),
    ("CMD_LEAVE", 0x0A),
    ("CMD_ST_ALOCK", 0x0B),
    ("CMD_LT_ALOCK", 0x0C),
    ("CMD_READY", 0x0F),
    ("CMD_STAT_RX", 0x21),
    ("CMD_STAT_TX", 0x22),
    ("CMD_STAT_RSSI", 0x23),
    ("CMD_STAT_SNR", 0x24),
    ("CMD_STAT_CHTM", 0x25),
    // The bug this test exists for: was 0x2C in the core.
    ("CMD_STAT_PHYPRM", 0x26),
    ("CMD_STAT_BAT", 0x27),
    ("CMD_STAT_CSMA", 0x28),
    ("CMD_STAT_TEMP", 0x29),
    ("CMD_PLATFORM", 0x48),
    ("CMD_MCU", 0x49),
    ("CMD_FW_VERSION", 0x50),
    ("CMD_UNKNOWN", 0xFE),
];

fn parse(src: &str) -> BTreeMap<String, u8> {
    let mut out = BTreeMap::new();
    for line in src.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("pub const CMD_") else {
            continue;
        };
        let Some((name, val)) = rest.split_once(": u8 = 0x") else {
            continue;
        };
        let hex: String = val.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
        if let Ok(v) = u8::from_str_radix(&hex, 16) {
            out.insert(format!("CMD_{name}"), v);
        }
    }
    out
}

#[test]
fn parser_finds_the_expected_constants() {
    // Guard against a silent no-op: if the source layout changes so this parser
    // finds nothing, every assertion below would pass vacuously.
    let c = parse(CORE_SRC);
    let h = parse(HOST_SRC);
    assert!(
        c.len() >= 25,
        "parsed only {} constants from protocol.rs — parser is broken",
        c.len()
    );
    assert!(
        h.len() >= 25,
        "parsed only {} constants from rnode.rs — parser is broken",
        h.len()
    );
}

#[test]
fn no_duplicated_constant_diverges() {
    let c = parse(CORE_SRC);
    let h = parse(HOST_SRC);

    let mut diverged = Vec::new();
    for (name, cv) in &c {
        if let Some(hv) = h.get(name) {
            if cv != hv {
                diverged.push(format!("{name}: core=0x{cv:02X} host=0x{hv:02X}"));
            }
        }
    }
    assert!(
        diverged.is_empty(),
        "constants defined in both modules with different values:\n  {}",
        diverged.join("\n  ")
    );

    let shared = c.keys().filter(|k| h.contains_key(*k)).count();
    assert_eq!(
        shared, 26,
        "expected 26 command bytes common to both modules, found {shared}. \
         If a constant was intentionally added to or removed from one side, update \
         this number and say why in the commit message."
    );
}

#[test]
fn both_modules_agree_with_upstream_rnode_firmware() {
    let c = parse(CORE_SRC);
    let h = parse(HOST_SRC);
    let mut bad = Vec::new();
    for (name, up) in UPSTREAM {
        for (side, m) in [("core", &c), ("host", &h)] {
            match m.get(*name) {
                Some(v) if v == up => {}
                Some(v) => bad.push(format!(
                    "{name}: {side}=0x{v:02X} but upstream Framing.h says 0x{up:02X}"
                )),
                None => bad.push(format!("{name}: missing from {side}")),
            }
        }
    }
    assert!(
        bad.is_empty(),
        "disagreement with markqvist/RNode_Firmware Framing.h:\n  {}",
        bad.join("\n  ")
    );
}
