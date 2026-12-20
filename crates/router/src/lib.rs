#![no_std]
#![forbid(unsafe_code)]

mod crypto;
mod dhcp;
mod engine;
mod flow;
pub mod mgmt;
mod neighbor;
mod packet;
mod prefix;

use core::net::{Ipv4Addr, Ipv6Addr};
pub use engine::{PortStats, RouterEngine, Stats};
pub use packet::{FRAME_SIZE, Mac, PacketBuf};

pub const MAX_PORTS: usize = 4;
const MAX_LANS: usize = MAX_PORTS - 1;
pub const MANAGEMENT_PORT: u16 = 51800;

/// Runtime notifications issued by one flush, not initialization writes.
#[derive(Default)]
pub struct Doorbells {
    pub rx: bool,
    pub tx: bool,
    pub tx_low: bool,
}

#[allow(
    clippy::result_large_err,
    reason = "A failed transmit must return ownership without allocation"
)]
pub trait NicDriver {
    fn mac_addr(&self) -> Mac;
    fn link_up(&self) -> bool;
    /// Slow-path link sampling and driver recovery, not called per packet.
    fn poll_link(&mut self, _now: u64) -> bool {
        self.link_up()
    }
    fn mtu(&self) -> u16;
    fn try_rx(&mut self) -> Option<PacketBuf>;
    fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf>;
    fn reclaim_tx(&mut self);

    /// The polling path can reuse storage and defer doorbells until flush().
    fn try_rx_into(&mut self, pkt: &mut PacketBuf) -> Option<()> {
        *pkt = self.try_rx()?;
        Some(())
    }
    fn enqueue_tx(&mut self, pkt: &PacketBuf) -> bool {
        self.try_tx(pkt.clone()).is_ok()
    }
    /// Publish recycled RX descriptors and queued TX, even on a partial poll.
    fn flush(&mut self) -> Doorbells {
        Doorbells::default()
    }
}

#[derive(Clone, Copy)]
pub struct Config {
    /// Optional exact PCI-order MAC list. Entry zero is the WAN.
    pub ports: [Option<Mac>; MAX_PORTS],
    /// First LAN router address; subsequent LANs use consecutive /24s.
    pub lan: Ipv4Addr,
    pub wan: Option<(Ipv4Addr, u8, Ipv4Addr)>,
    pub wan6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub prefix: Option<(Ipv6Addr, u8)>,
    pub dns: [Ipv4Addr; 2],
    pub dns6: Ipv6Addr,
    pub dhcp4: bool,
    pub dhcp6: bool,
    pub request_na: bool,
    pub key: Option<[u8; 32]>,
    /// Fresh random input for HChaCha20. Never stored in the image.
    pub boot_salt: [u8; 16],
    /// Secret per-boot entropy behind transaction IDs and table hashing.
    /// Never stored in the image, and required to start.
    pub seed: [u8; 32],
    /// Upper 32 bits of the management nonce; must change on every boot.
    pub epoch: u32,
}

impl Config {
    /// Router address of the nth LAN: consecutive /24s from `lan`.
    pub(crate) fn lan_at(&self, n: usize) -> Option<Ipv4Addr> {
        let offset = u32::try_from(n).ok()?.checked_mul(256)?;
        let a = Ipv4Addr::from_bits(self.lan.to_bits().checked_add(offset)?);
        (a.is_private() && engine::host4(a, 24, a)).then_some(a)
    }

    /// Without a pinned port list the number of LANs is known only at boot;
    /// `validate_for` checks what a box with more NICs would make of it.
    pub fn validate(&self) -> Result<(), &'static str> {
        self.validate_for(self.ports.iter().flatten().count())
    }

    pub fn validate_for(&self, ports: usize) -> Result<(), &'static str> {
        use packet::{prefix4, prefix6, routable6, unicast4};
        let lans = ports.saturating_sub(1).clamp(1, MAX_LANS);
        if (0..lans).any(|n| self.lan_at(n).is_none()) {
            return Err("LAN must be an RFC1918 /24 host");
        }
        if !self.dns.into_iter().all(unicast4) || !routable6(self.dns6) {
            return Err("invalid DNS server");
        }
        if self.wan.is_some_and(|(a, len, g)| {
            !(1..=31).contains(&len)
                || !engine::host4(a, len, a)
                || !engine::host4(a, len, g)
                || a == g
                || (0..lans)
                    .filter_map(|n| self.lan_at(n))
                    .any(|lan| prefix4(lan, a, len.min(24)))
        }) {
            return Err("invalid or overlapping WAN network");
        }
        if self.wan6.is_some_and(|(a, g)| {
            !routable6(a)
                || !(g.is_unicast_link_local() || (routable6(g) && prefix6(a, g, 64) && g != a))
        }) || self.prefix.is_some_and(|(a, len)| {
            !routable6(a)
                || !(1..=64).contains(&len)
                || self.wan6.is_some_and(|(w, _)| prefix6(w, a, len))
        }) {
            return Err("invalid or overlapping IPv6 configuration");
        }
        if self
            .key
            .is_some_and(|k| k == [0; 32] || self.epoch == 0 || self.boot_salt == [0; 16])
        {
            return Err("management requires a nonzero PSK, boot salt and epoch");
        }
        let pinned = self.ports.iter().flatten().count();
        if pinned == 1
            || self.ports.iter().take(pinned).enumerate().any(|(i, mac)| {
                !mac.is_some_and(packet::unicast_mac) || self.ports.iter().take(i).any(|m| m == mac)
            })
        {
            return Err("ports must list distinct unicast WAN and LAN MACs");
        }
        Ok(())
    }

    /// Parse static fallbacks as data, never as Rust source or build directives.
    pub fn parse(text: &str) -> Option<Self> {
        let mut cfg = Self::DEFAULT;
        let mut seen = 0u16;
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=')?;
            let v = value.trim();
            let key = key.trim();
            let index = [
                "ports", "lan", "wan", "wan6", "prefix", "dns", "dns6", "dhcp4", "dhcp6", "ia_na",
            ]
            .iter()
            .position(|k| *k == key)?;
            let bit = 1u16.checked_shl(index as u32)?;
            if seen & bit != 0 {
                return None;
            }
            seen |= bit;
            match key {
                "ports" => {
                    for (i, addr) in v.split(',').enumerate() {
                        let mut parts = addr.trim().split(':');
                        let mut mac = [0; 6];
                        for byte in &mut mac {
                            let x = parts.next()?;
                            if x.len() != 2 || !x.bytes().all(|c| c.is_ascii_hexdigit()) {
                                return None;
                            }
                            *byte = u8::from_str_radix(x, 16).ok()?;
                        }
                        if parts.next().is_some() {
                            return None;
                        }
                        *cfg.ports.get_mut(i)? = Some(mac);
                    }
                }
                "lan" => cfg.lan = v.parse().ok()?,
                "wan" => {
                    let (net, g) = v.split_once(',')?;
                    let (a, l) = net.split_once('/')?;
                    cfg.wan = Some((a.parse().ok()?, l.parse().ok()?, g.parse().ok()?));
                }
                "wan6" => {
                    let (a, g) = v.split_once(',')?;
                    cfg.wan6 = Some((a.parse().ok()?, g.parse().ok()?));
                }
                "prefix" => {
                    let (a, l) = v.split_once('/')?;
                    cfg.prefix = Some((a.parse().ok()?, l.parse().ok()?));
                }
                "dns" => {
                    let (a, b) = v.split_once(',')?;
                    cfg.dns = [a.parse().ok()?, b.parse().ok()?];
                }
                "dns6" => cfg.dns6 = v.parse().ok()?,
                "dhcp4" => cfg.dhcp4 = v.parse().ok()?,
                "dhcp6" => cfg.dhcp6 = v.parse().ok()?,
                "ia_na" => cfg.request_na = v.parse().ok()?,
                _ => return None,
            }
        }
        Some(cfg)
    }

    pub const DEFAULT: Self = Self {
        ports: [None; MAX_PORTS],
        lan: Ipv4Addr::new(192, 168, 100, 1),
        wan: None,
        wan6: None,
        prefix: None,
        dns: [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(9, 9, 9, 9)],
        dns6: Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
        dhcp4: true,
        dhcp6: true,
        request_na: false,
        key: None,
        boot_salt: [0; 16],
        seed: [0; 32],
        epoch: 0,
    };
}

impl Default for Config {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[cfg(test)]
extern crate std;
#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used
)]
mod tests;
