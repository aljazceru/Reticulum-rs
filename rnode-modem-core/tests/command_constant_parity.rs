//! Parity between the modem core's command bytes and the host interface's.
//!
//! The two crates declare the RNode `CMD_*` bytes independently. This parses
//! both source files at test time and fails on any constant they share that
//! disagrees, so constants added later are covered without editing this file.
//! `UPSTREAM` additionally pins both sides to the RNode firmware's values.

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
fn no_duplicated_constant_diverges() {
    let c = parse(CORE_SRC);
    let h = parse(HOST_SRC);

    let mut diverged = Vec::new();
    for (name, cv) in &c {
        if let Some(hv) = h.get(name)
            && cv != hv
        {
            diverged.push(format!("{name}: core=0x{cv:02X} host=0x{hv:02X}"));
        }
    }
    assert!(
        diverged.is_empty(),
        "constants defined in both modules with different values:\n  {}",
        diverged.join("\n  ")
    );
}

// Every upstream name must be found on both sides, so a parser that silently
// matches nothing fails here instead of passing the test above vacuously.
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
