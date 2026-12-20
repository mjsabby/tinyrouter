use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::NicDriver;
use crate::engine::{Poll, RouterEngine, WAN};
use crate::packet::*;
use crate::prefix::{MAX_LAN_PREFIXES, MAX_LAN_VALID};

pub const NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ROUTERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
const CAPACITY: usize = 256;
const TWO_HOURS: u64 = 7_200_000;
const RA_CAPACITY: usize = 88 + 32 * MAX_LAN_PREFIXES;
const _: () = assert!(40 + RA_CAPACITY <= 1280);

pub fn link_local([a, b, c, d, e, f]: Mac) -> Ipv6Addr {
    Ipv6Addr::from_bits(
        0xfe80_u128 << 112 | u128::from(u64::from_be_bytes([a ^ 2, b, c, 0xff, 0xfe, d, e, f])),
    )
}

pub fn solicited(a: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from_bits(0xff02_0000_0000_0000_0000_0001_ff00_0000 | (a.to_bits() & 0xff_ffff))
}

pub fn multicast_mac(a: Ipv6Addr) -> Mac {
    let [a, b, c, d] = (a.to_bits() as u32).to_be_bytes();
    [0x33, 0x33, a, b, c, d]
}

#[derive(Clone, Copy)]
enum Dad {
    Pending,
    Waiting(u64),
    Ready,
    /// Another node holds the address. Probe again at this time: the claim
    /// may have been transient, or forged.
    Duplicate(u64),
}

#[derive(Clone, Copy)]
pub(crate) struct Address {
    ip: Option<Ipv6Addr>,
    state: Dad,
}

impl Address {
    pub const NONE: Self = Self {
        ip: None,
        state: Dad::Pending,
    };

    pub fn set(&mut self, ip: Option<Ipv6Addr>) {
        if self.ip != ip {
            self.ip = ip;
            self.restart();
        }
    }

    pub fn restart(&mut self) {
        self.state = Dad::Pending;
    }

    pub fn ready(self) -> Option<Ipv6Addr> {
        self.ip.filter(|_| matches!(self.state, Dad::Ready))
    }

    /// The address this interface is meant to hold, usable yet or not.
    pub fn assigned(self) -> Option<Ipv6Addr> {
        self.ip
    }

    fn conflict(&mut self, ip: Ipv6Addr, now: u64) -> bool {
        if self.ip == Some(ip) && self.ready().is_none() {
            self.state = Dad::Duplicate(now.saturating_add(60_000));
            return true;
        }
        false
    }

    fn probe(&mut self, now: u64) -> Option<Ipv6Addr> {
        match self.state {
            Dad::Pending => {
                let ip = self.ip?;
                self.state = Dad::Waiting(now.saturating_add(1000));
                return Some(ip);
            }
            Dad::Waiting(t) if t <= now => self.state = Dad::Ready,
            Dad::Duplicate(t) if t <= now => self.state = Dad::Pending,
            _ => {}
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Incomplete,
    Reachable,
    Stale,
    Probe,
}

#[derive(Clone, Copy)]
pub(crate) struct Entry {
    pub ip: IpAddr,
    pub mac: Mac,
    pub state: State,
    due: u64,
    tries: u8,
    used: bool,
}

pub(crate) struct Cache {
    pub entries: [Option<Entry>; CAPACITY],
    pending: [Option<(IpAddr, PacketBuf)>; 4],
    // Last successful slot by address family and low byte, never a cached MAC.
    hints: [[u8; 256]; 2],
}

impl Cache {
    pub const fn new() -> Self {
        Self {
            entries: [None; CAPACITY],
            pending: [const { None }; 4],
            hints: [[0; 256]; 2],
        }
    }

    pub fn flush(&mut self, v6: bool) {
        for slot in &mut self.entries {
            if slot.is_some_and(|e| e.ip.is_ipv6() == v6) {
                *slot = None;
            }
        }
        self.flush_pending(v6);
    }

    pub fn flush_pending(&mut self, v6: bool) {
        for pkt in &mut self.pending {
            if pkt.as_ref().is_some_and(|(ip, _)| ip.is_ipv6() == v6) {
                *pkt = None;
            }
        }
    }

    fn get(&mut self, ip: IpAddr) -> Option<&mut Entry> {
        let (family, low) = match ip {
            IpAddr::V4(a) => (0, a.octets()[3]),
            IpAddr::V6(a) => (1, a.octets()[15]),
        };
        let hint = self.hints.get_mut(family)?.get_mut(usize::from(low))?;
        let matches = |slot: &Option<Entry>| slot.as_ref().is_some_and(|e| e.ip == ip);
        let mut i = usize::from(*hint);
        // Collisions, flushes and slot reuse only cost a bounded scan.
        if !self.entries.get(i).is_some_and(matches) {
            i = self.entries.iter().position(matches)?;
            *hint = i as u8;
        }
        self.entries.get_mut(i)?.as_mut()
    }

    fn insert(&mut self, entry: Entry) -> Option<()> {
        if let Some(e) = self.get(entry.ip) {
            *e = Entry {
                used: e.used,
                ..entry
            };
            return Some(());
        }
        // Idle entries go first. One that is carrying traffic (a gateway)
        // yields only to a lookup the router itself needs, never to a node
        // that merely announced itself.
        let demand = entry.state == State::Incomplete;
        let i = self.entries.iter().position(Option::is_none).or_else(|| {
            self.entries
                .iter()
                .enumerate()
                .filter_map(|(i, e)| {
                    let e = e.as_ref()?;
                    (e.state != State::Incomplete && (demand || !e.used))
                        .then_some((e.used, e.due, i))
                })
                .min()
                .map(|(_, _, i)| i)
        })?;
        *self.entries.get_mut(i)? = Some(entry);
        Some(())
    }
}

pub fn arp_frame(
    src: Mac,
    own: Ipv4Addr,
    target: Ipv4Addr,
    reply: Option<Mac>,
) -> Option<PacketBuf> {
    let mut pkt = PacketBuf::zeroed(42)?;
    ethernet(&mut pkt, src, reply.unwrap_or(BROADCAST), ARP)?;
    let arp = pkt.bytes_mut().get_mut(14..)?;
    put(
        arp,
        0,
        &[0, 1, 8, 0, 6, 4, 0, if reply.is_some() { 2 } else { 1 }],
    )?;
    put(arp, 8, &src)?;
    put(arp, 14, &own.octets())?;
    put(arp, 18, &reply.unwrap_or([0; 6]))?;
    put(arp, 24, &target.octets())?;
    Some(pkt)
}

fn nd_options(mut b: &[u8], mac: Mac, expected: u8) -> Option<()> {
    let mut seen = false;
    while !b.is_empty() {
        let [kind, size] = *b.first_chunk::<2>()?;
        if size == 0 {
            return None;
        }
        if matches!(kind, 1 | 2) {
            if kind != expected || seen || size != 1 || read::<6>(b, 2)? != mac {
                return None;
            }
            seen = true;
        }
        b = b.get(usize::from(size).checked_mul(8)?..)?;
    }
    Some(())
}

impl<const N: usize> RouterEngine<N> {
    pub(crate) fn choose_wan6(&mut self) {
        let live =
            |a: Option<(Ipv6Addr, u64)>| a.filter(|(_, until)| *until > self.now).map(|(a, _)| a);
        let ip = [
            live(self.clients.na),
            live(self.slaac),
            self.cfg.wan6.map(|(a, _)| a),
        ]
        .into_iter()
        .flatten()
        .find(|a| !self.internal6(*a));
        if let Some(p) = self.port_mut(WAN) {
            p.global.set(ip);
        }
    }
}

impl<const N: usize, D: NicDriver> Poll<'_, N, D> {
    fn learn(&mut self, i: usize, ip: IpAddr, mac: Mac) -> Option<()> {
        if self.r.owns(ip) || !self.r.port(i)?.on_link(ip) || !unicast_mac(mac) {
            return None;
        }
        let due = self
            .r
            .now
            .saturating_add(if ip.is_ipv6() { 30_000 } else { 300_000 });
        self.r.port_mut(i)?.cache.insert(Entry {
            ip,
            mac,
            due,
            tries: 0,
            used: false,
            state: State::Reachable,
        })?;
        for slot in 0..4 {
            let pkt = self.r.port_mut(i)?.cache.pending.get_mut(slot)?;
            if pkt.as_ref().is_some_and(|(addr, _)| *addr == ip) {
                let (_, mut pkt) = pkt.take()?;
                self.send(i, mac, &mut pkt);
            }
        }
        Some(())
    }

    pub(crate) fn resolve(&mut self, i: usize, next: IpAddr, pkt: &mut PacketBuf) -> Option<()> {
        let now = self.r.now;
        let port = self.r.port_mut(i)?;
        if !port.up {
            return None;
        }
        let cache = &mut port.cache;
        let ask = if let Some(e) = cache.get(next) {
            if e.state != State::Incomplete {
                e.used = true;
                if e.state != State::Probe && (e.state == State::Stale || e.due <= now) {
                    e.state = State::Probe;
                    e.due = now;
                    e.tries = 0;
                }
                let mac = e.mac;
                return self.send(i, mac, pkt);
            }
            false
        } else {
            true
        };
        if ask {
            if cache
                .entries
                .iter()
                .flatten()
                .filter(|e| e.state == State::Incomplete)
                .count()
                >= CAPACITY / 4
            {
                return None;
            }
            cache.insert(Entry {
                ip: next,
                mac: [0; 6],
                state: State::Incomplete,
                due: now.saturating_add(1000),
                tries: 1,
                used: false,
            })?;
            self.query(i, next)?;
        }
        // A full hold queue loses only this packet, not the resolution query.
        let pending = &mut self.r.port_mut(i)?.cache.pending;
        let slot = pending.iter_mut().find(|p| p.is_none())?;
        *slot = Some((next, pkt.clone()));
        Some(())
    }

    fn query(&mut self, i: usize, next: IpAddr) -> Option<()> {
        let p = self.r.port(i)?;
        match next {
            IpAddr::V4(a) => self.send(i, BROADCAST, &mut arp_frame(p.mac, p.v4?.0, a, None)?),
            IpAddr::V6(a) => self.solicit(i, a, false),
        }
    }

    pub(crate) fn arp(&mut self, i: usize, mac: Mac, b: &[u8]) -> Option<()> {
        let port = self.r.port(i)?;
        let (own, src) = (port.v4?.0, ip4(b, 14)?);
        let opcode = word(b, 6)?;
        if read::<6>(b, 0)? != [0, 1, 8, 0, 6, 4]
            || read::<6>(b, 8)? != mac
            || ip4(b, 24)? != own
            || !matches!(opcode, 1 | 2)
        {
            return None;
        }
        let ours = port.mac;
        if opcode == 2
            && (read::<6>(b, 18)? != ours || self.r.port_mut(i)?.cache.get(src.into()).is_none())
        {
            return None;
        }
        if !src.is_unspecified() {
            if !unicast4(src) || self.r.owns(src.into()) {
                return None;
            }
            self.learn(i, src.into(), mac);
        }
        if opcode == 1 {
            self.send(i, mac, &mut arp_frame(ours, own, src, Some(mac))?)?;
        }
        Some(())
    }

    fn solicit(&mut self, i: usize, target: Ipv6Addr, dad: bool) -> Option<()> {
        let p = self.r.port(i)?;
        let dst = solicited(target);
        let mut data = [0; 32];
        data[0] = 135;
        put(&mut data, 8, &target.octets())?;
        let (src, len) = if dad {
            (Ipv6Addr::UNSPECIFIED, 24)
        } else {
            put(&mut data, 24, &[1, 1])?;
            put(&mut data, 26, &p.mac)?;
            (p.link.ready()?, 32)
        };
        let mut pkt = frame(src.into(), dst.into(), ICMP6, 255, data.get(..len)?)?;
        self.send(i, multicast_mac(dst), &mut pkt)
    }

    /// Periodic multicast advertisement, or with `to` a solicited answer.
    fn announce(&mut self, i: usize, to: Option<(Ipv6Addr, Mac)>) -> Option<()> {
        let p = self.r.port(i)?;
        let src = p.link.ready()?;
        if i == WAN {
            let mut b = [0; 16];
            b[0] = 133;
            put(&mut b, 8, &[1, 1])?;
            put(&mut b, 10, &p.mac)?;
            let mut pkt = frame(src.into(), ROUTERS.into(), ICMP6, 255, &b)?;
            self.send(i, multicast_mac(ROUTERS), &mut pkt)?;
            self.r.port_mut(i)?.announce_at = self.r.now.saturating_add(4000);
        } else {
            let mut b = [0; RA_CAPACITY];
            put(&mut b, 0, &[134, 0, 0, 0, 64])?;
            let active = self.r.gw6.is_some() && p.global.ready().is_some();
            set16(&mut b, 6, if active { 1800 } else { 0 })?;
            put(&mut b, 16, &[1, 1])?;
            put(&mut b, 18, &p.mac)?;
            put(&mut b, 24, &[5, 1])?;
            set32(&mut b, 28, u32::from(p.mtu))?;
            let mut len = 32usize;
            let mut interval = 200_000;
            if let Some(own) = p.global.ready() {
                let remaining = |t: u64| {
                    (t.saturating_sub(self.r.now) / 1000).min(u64::from(MAX_LAN_VALID)) as u32
                };
                let valid = remaining(self.r.valid);
                interval = interval.min(u64::from(valid).saturating_mul(300).max(3000));
                put(&mut b, 32, &[3, 4, 64, 0xc0])?;
                set32(&mut b, 36, valid)?;
                set32(&mut b, 40, remaining(self.r.preferred).min(valid))?;
                put(
                    &mut b,
                    48,
                    &(own.to_bits() & (u128::MAX << 64)).to_be_bytes(),
                )?;
                put(&mut b, 64, &[25, 3])?;
                set32(&mut b, 68, valid.min(1200))?;
                put(&mut b, 72, &self.r.cfg.dns6.octets())?;
                len = 88;
            }
            for old in p.prefixes.retired(self.r.now) {
                // Withdraw every stale /64 for at least the longest valid
                // lifetime any LAN advertisement could have given it.
                put(&mut b, len, &[3, 4, 64, 0xc0])?;
                put(&mut b, len.checked_add(16)?, &old.octets())?;
                len = len.checked_add(32)?;
            }
            let (dst, mac) = to.unwrap_or((NODES, multicast_mac(NODES)));
            let mut pkt = frame(src.into(), dst.into(), ICMP6, 255, b.get(..len)?)?;
            self.send(i, mac, &mut pkt)?;
            if to.is_none() {
                let now = self.r.now;
                let p = self.r.port_mut(i)?;
                p.announced = now;
                p.announce_at = now.saturating_add(interval);
            }
        }
        Some(())
    }

    fn advertisement(&mut self, mac: Mac, src: Ipv6Addr, b: &[u8]) -> Option<()> {
        if !src.is_unicast_link_local() {
            return None;
        }
        // One default router at a time. While a discovered one is alive, no
        // other address can take the route, the WAN address or its neighbor
        // entry. (A configured gateway does give way to a discovered one.)
        let now = self.r.now;
        let discovered = self.r.gw6.filter(|_| self.r.gw_until != u64::MAX);
        if discovered.is_some_and(|router| router != src) {
            return None;
        }
        let mut options = b.get(16..)?;
        nd_options(options, mac, 1)?;
        let held = self.r.slaac;
        let mut auto = None;
        while !options.is_empty() {
            let [kind, units] = *options.first_chunk::<2>()?;
            let (opt, rest) = options.split_at_checked(usize::from(units).checked_mul(8)?)?;
            if kind == 3 && units == 4 && opt.get(2) == Some(&64) && opt.get(3)? & 0x40 != 0 {
                let prefix = ip6(opt, 16)?;
                let seconds = long(opt, 4)?;
                if routable6(prefix) && long(opt, 8)? <= seconds {
                    let id = link_local(self.r.port(WAN)?.mac).to_bits() as u64;
                    let addr = Ipv6Addr::from_bits(
                        (prefix.to_bits() & (u128::MAX << 64)) | u128::from(id),
                    );
                    let valid = u64::from(seconds).saturating_mul(1000);
                    let until = match held {
                        _ if self.r.internal6(addr) => None,
                        // RFC 4862 5.5.3(e): an unauthenticated advertisement
                        // may extend the lifetime of an address in use, but
                        // not cut what remains of it below two hours.
                        Some((a, t)) if a == addr => {
                            let remaining = t.saturating_sub(now);
                            Some(if valid > TWO_HOURS || valid > remaining {
                                now.saturating_add(valid)
                            } else if remaining <= TWO_HOURS {
                                t
                            } else {
                                now.saturating_add(TWO_HOURS)
                            })
                        }
                        // Nothing to withdraw from an address never configured.
                        _ if valid == 0 => None,
                        _ => Some(now.saturating_add(valid)),
                    };
                    if let Some(until) = until {
                        auto = Some((addr, until));
                    }
                }
            }
            options = rest;
        }
        if let Some((addr, t)) = auto {
            self.r.slaac = (t > self.r.now).then_some((addr, t));
            self.r.choose_wan6();
        }
        let seconds = u64::from(word(b, 6)?);
        if seconds > 0 {
            if self.r.gw6.is_none() {
                self.announce_lans();
            }
            self.r.gw6 = Some(src);
            self.r.gw_until = now.saturating_add(seconds.saturating_mul(1000));
        } else if discovered == Some(src) {
            self.r.gw_until = 0;
        }
        self.learn(WAN, src.into(), mac)
    }

    pub(crate) fn ndp(&mut self, i: usize, mac: Mac, ip: Ip, b: &[u8]) -> Option<()> {
        let (IpAddr::V6(src), IpAddr::V6(dst)) = (ip.src, ip.dst) else {
            return None;
        };
        let now = self.r.now;
        let p = self.r.port(i)?;
        let own = p.link.ready() == Some(dst) || p.global.ready() == Some(dst);
        let unknown = src.is_unspecified();
        if ip.hops != 255 || b.get(1) != Some(&0) || src.is_multicast() || src.is_loopback() {
            return None;
        }
        match *b.first()? {
            133 if i != WAN && (dst == ROUTERS || own) => {
                nd_options(b.get(8..)?, mac, if unknown { 0 } else { 1 })?;
                if unknown {
                    // No address to answer. Bring the next multicast
                    // advertisement forward, but never to within three
                    // seconds of the last (RFC 4861 MIN_DELAY_BETWEEN_RAS).
                    let p = self.r.port_mut(i)?;
                    p.announce_at = p.announce_at.min(p.announced.saturating_add(3000));
                    return Some(());
                }
                // Answer the solicitor alone, within a per-tick budget, so a
                // flood of solicitations is not relayed to the whole link.
                self.learn(i, src.into(), mac);
                self.r.solicited_left = self.r.solicited_left.checked_sub(1)?;
                self.announce(i, Some((src, mac)))
            }
            134 if i == WAN && (dst == NODES || own) => self.advertisement(mac, src, b),
            kind @ (135 | 136) => {
                let target = ip6(b, 8)?;
                if target.is_unspecified() || target.is_multicast() {
                    return None;
                }
                let option = if kind == 136 {
                    2
                } else if unknown {
                    0
                } else {
                    1
                };
                nd_options(b.get(24..)?, mac, option)?;
                if kind == 136 {
                    if unknown || (!own && dst != NODES) || (!own && b.get(4)? & 0x40 != 0) {
                        return None;
                    }
                    let p = self.r.port_mut(i)?;
                    if p.link.conflict(target, now) || p.global.conflict(target, now) {
                        return Some(());
                    }
                    let known = p.cache.get(target.into())?;
                    // Without the Override flag an advertisement does not
                    // replace an address already known (RFC 4861 7.2.5).
                    if known.state != State::Incomplete && known.mac != mac && b.get(4)? & 0x20 == 0
                    {
                        return Some(());
                    }
                    return self.learn(i, target.into(), mac);
                }
                if dst != solicited(target) && (unknown || dst != target) {
                    return None;
                }
                let p = self.r.port_mut(i)?;
                if unknown && (p.link.conflict(target, now) || p.global.conflict(target, now)) {
                    return Some(());
                }
                if p.link.ready() != Some(target) && p.global.ready() != Some(target) {
                    return None;
                }
                let mut reply = [0; 32];
                reply[0] = 136;
                reply[4] = if unknown { 0xa0 } else { 0xe0 };
                put(&mut reply, 8, &target.octets())?;
                put(&mut reply, 24, &[2, 1])?;
                put(&mut reply, 26, &p.mac)?;
                let (to, dest) = if unknown {
                    (NODES, multicast_mac(NODES))
                } else {
                    self.learn(i, src.into(), mac);
                    (src, mac)
                };
                self.send(
                    i,
                    dest,
                    &mut frame(target.into(), to.into(), ICMP6, 255, &reply)?,
                )
            }
            _ => None,
        }
    }

    fn announce_lans(&mut self) {
        for i in 1..self.r.links().len() {
            if let Some(p) = self.r.port_mut(i) {
                p.announce_at = 0;
            }
        }
    }

    pub(crate) fn neighbor_tick(&mut self) {
        let now = self.r.now;
        if self.r.gw_until <= now {
            self.r.gw6 = self.r.cfg.wan6.map(|(_, g)| g);
            self.r.gw_until = u64::MAX;
            self.announce_lans();
        }
        if self.r.slaac.is_some_and(|(_, t)| t <= now) {
            self.r.slaac = None;
            self.r.choose_wan6();
        }
        for i in 0..self.r.links().len() {
            let Some(p) = self.r.port_mut(i) else {
                continue;
            };
            p.prefixes.expire(now);
            if !p.up {
                continue;
            }
            let ready = p.global.ready().is_some();
            let probes = [p.link.probe(now), p.global.probe(now)];
            if i != WAN && !ready && p.global.ready().is_some() {
                p.announce_at = 0;
            }
            let announce = p.announce_at <= now && p.link.ready().is_some();
            for addr in probes.into_iter().flatten() {
                if self.solicit(i, addr, true).is_none()
                    && let Some(port) = self.r.port_mut(i)
                {
                    // Never treat an untransmitted solicitation as successful DAD.
                    for a in [&mut port.link, &mut port.global] {
                        if a.ip == Some(addr) {
                            a.restart();
                        }
                    }
                }
            }
            if announce
                && (i != WAN
                    || self.r.gw6.is_none()
                    || self.r.port(i).is_some_and(|p| p.announce_at == 0))
            {
                self.announce(i, None);
            }
            for j in 0..CAPACITY {
                let Some(p) = self.r.port_mut(i) else { break };
                let Some(slot) = p.cache.entries.get_mut(j) else {
                    break;
                };
                let Some(e) = slot.as_mut() else { continue };
                if e.due > now {
                    continue;
                }
                let ip = e.ip;
                match e.state {
                    State::Reachable if ip.is_ipv6() => {
                        e.state = State::Stale;
                        e.due = now.saturating_add(300_000);
                    }
                    State::Reachable if e.used => {
                        // Stays only if it is used again after answering.
                        e.used = false;
                        e.state = State::Probe;
                        e.tries = 1;
                        e.due = now.saturating_add(1000);
                        self.query(i, ip);
                    }
                    State::Incomplete | State::Probe if e.tries < 3 => {
                        e.tries = e.tries.saturating_add(1);
                        e.due = now.saturating_add(1000);
                        self.query(i, ip);
                    }
                    _ => {
                        *slot = None;
                        let mut lost = 0u8;
                        for pkt in &mut p.cache.pending {
                            if pkt.as_ref().is_some_and(|(a, _)| *a == ip) {
                                *pkt = None;
                                lost = lost.saturating_add(1u8);
                            }
                        }
                        for _ in 0..lost {
                            self.dropped(i);
                        }
                    }
                }
            }
        }
    }
}
