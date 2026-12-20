use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::crypto::Rng;
use crate::dhcp::{Clients, Pool};
use crate::flow::{Inbound, Key, MAX_FLOWS, MAX_RULES, Rule, Table};
use crate::neighbor::{Address, Cache, link_local, multicast_mac};
use crate::packet::*;
use crate::prefix::PrefixHistory;
use crate::{Config, MANAGEMENT_PORT, MAX_LANS, MAX_PORTS, NicDriver};

pub(crate) const WAN: usize = 0;
const RX_BURST: usize = 32;

#[derive(Clone, Copy, Default)]
pub struct PortStats {
    pub rx: u64,
    pub tx: u64,
    pub drops: u64,
    pub rx_bursts: u64,
    pub rx_full: u64,
    pub rx_db: u64,
    pub tx_db: u64,
    pub tx_low: u64,
    pub tx_drops: u64,
}

pub struct Stats {
    pub ports: [PortStats; MAX_PORTS],
    pub local_tcp_dropped: u64,
}

pub(crate) struct Port {
    pub mac: Mac,
    pub up: bool,
    pub mtu: u16,
    pub v4: Option<(Ipv4Addr, u8)>,
    pub link: Address,
    pub global: Address,
    pub cache: Cache,
    pub leases: Pool,
    pub announce_at: u64,
    /// When the last multicast router advertisement went out.
    pub announced: u64,
    pub prefixes: PrefixHistory,
}

impl Port {
    const fn new() -> Self {
        Self {
            mac: [0; 6],
            up: false,
            mtu: 1500,
            v4: None,
            link: Address::NONE,
            global: Address::NONE,
            cache: Cache::new(),
            leases: Pool::new(),
            announce_at: 0,
            announced: 0,
            prefixes: PrefixHistory::new(),
        }
    }

    pub fn on_link(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.is_some_and(|(own, len)| host4(own, len, a)),
            IpAddr::V6(a) => {
                a.is_unicast_link_local()
                    || self
                        .global
                        .ready()
                        .is_some_and(|own| routable6(a) && prefix6(own, a, 64))
            }
        }
    }

    /// Inside this port's subnet at all, usable host address or not. A /64
    /// is the port's from the moment it is assigned. While the router's own
    /// address in it is being checked or is in conflict, or the port has no
    /// link, the prefix does not become anybody else's.
    fn subnet(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.is_some_and(|(own, len)| prefix4(a, own, len)),
            IpAddr::V6(a) => self
                .global
                .assigned()
                .is_some_and(|own| prefix6(own, a, 64)),
        }
    }

    fn owns(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(a) => self.v4.is_some_and(|(own, _)| own == a),
            IpAddr::V6(a) => self.link.ready() == Some(a) || self.global.ready() == Some(a),
        }
    }
}

pub(crate) fn host4(own: Ipv4Addr, len: u8, a: Ipv4Addr) -> bool {
    if !unicast4(a) || !prefix4(a, own, len) {
        return false;
    }
    let mask = u32::MAX.checked_shr(u32::from(len)).unwrap_or(0);
    let host = a.to_bits() & mask;
    len >= 31 || (host != 0 && host != mask)
}

fn lan6(prefix: Option<(Ipv6Addr, u8)>, n: usize) -> Option<Ipv6Addr> {
    let (base, len) = prefix?;
    let mask = u128::MAX.checked_shl(128u32.checked_sub(u32::from(len))?)?;
    let a = Ipv6Addr::from_bits((base.to_bits() & mask) | ((n as u128) << 64) | 1);
    (prefix6(a, base, len) && routable6(a)).then_some(a)
}

pub struct RouterEngine<const N: usize = MAX_FLOWS> {
    pub stats: Stats,
    pub(crate) cfg: Config,
    ports: [Port; MAX_PORTS],
    count: usize,
    pub(crate) nat: Table<N, N>,
    pub(crate) fw: Table<N>,
    pub(crate) rules: [Option<Rule>; MAX_RULES],
    pub(crate) clients: Clients,
    pub(crate) gw4: Option<Ipv4Addr>,
    pub(crate) gw6: Option<Ipv6Addr>,
    pub(crate) gw_until: u64,
    pub(crate) slaac: Option<(Ipv6Addr, u64)>,
    pub(crate) prefix: Option<(Ipv6Addr, u8)>,
    pub(crate) preferred: u64,
    pub(crate) valid: u64,
    pub(crate) last_nonce: u64,
    pub(crate) issued: u64,
    /// Issue times of the latest management grants, by low nonce byte.
    pub(crate) grants: [u64; 256],
    pub(crate) rng: Rng,
    pub(crate) now: u64,
    pub(crate) started: u64,
    pub(crate) reboot: bool,
    /// Per-tick budgets: ICMP errors and echo replies by ingress port,
    /// solicited advertisements.
    errors_left: [u8; MAX_PORTS],
    echoes_left: [u8; MAX_PORTS],
    pub(crate) solicited_left: u8,
    tick_at: u64,
}

impl<const N: usize> Default for RouterEngine<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RouterEngine<N> {
    pub const fn new() -> Self {
        Self {
            stats: Stats {
                ports: [PortStats {
                    rx: 0,
                    tx: 0,
                    drops: 0,
                    rx_bursts: 0,
                    rx_full: 0,
                    rx_db: 0,
                    tx_db: 0,
                    tx_low: 0,
                    tx_drops: 0,
                }; MAX_PORTS],
                local_tcp_dropped: 0,
            },
            cfg: Config::DEFAULT,
            ports: [const { Port::new() }; MAX_PORTS],
            count: 0,
            nat: Table::new(),
            fw: Table::new(),
            rules: [None; MAX_RULES],
            clients: Clients::new(),
            gw4: None,
            gw6: None,
            gw_until: u64::MAX,
            slaac: None,
            prefix: None,
            preferred: 0,
            valid: 0,
            last_nonce: 0,
            issued: 0,
            grants: [0; 256],
            rng: Rng::new(),
            now: 0,
            started: 0,
            reboot: false,
            errors_left: [0; MAX_PORTS],
            echoes_left: [0; MAX_PORTS],
            solicited_left: 0,
            tick_at: 0,
        }
    }

    pub fn start(
        &mut self,
        cfg: Config,
        nics: &[impl NicDriver],
        now: u64,
    ) -> Result<(), &'static str> {
        if self.count != 0
            || !(2..=MAX_PORTS).contains(&nics.len())
            || !(1..=MAX_FLOWS).contains(&N)
        {
            return Err("invalid engine size, port count or repeated start");
        }
        cfg.validate_for(nics.len())?;
        if cfg.seed == [0; 32] {
            return Err("boot entropy is required");
        }
        if cfg.ports[0].is_some()
            && !cfg
                .ports
                .iter()
                .flatten()
                .copied()
                .eq(nics.iter().map(NicDriver::mac_addr))
        {
            return Err("WAN/LAN MAC order or interface count does not match ports");
        }
        self.cfg = cfg;
        self.started = now;
        self.now = now;
        self.last_nonce = u64::from(cfg.epoch) << 32;
        self.issued = self.last_nonce;
        self.rng.seed(&cfg.seed);
        self.nat.rekey([self.rng.u64(), self.rng.u64()]);
        self.fw.rekey([self.rng.u64(), self.rng.u64()]);
        for (i, (p, nic)) in self.ports.iter_mut().zip(nics).enumerate() {
            p.mac = nic.mac_addr();
            if !unicast_mac(p.mac)
                || nics.iter().take(i).any(|d| d.mac_addr() == p.mac)
                || !(1280..=2034).contains(&nic.mtu())
            {
                return Err("invalid MAC, duplicate MAC or unsupported MTU");
            }
            p.link.set(Some(link_local(p.mac)));
            p.up = nic.link_up();
            p.mtu = nic.mtu();
            if i != WAN {
                let a = cfg
                    .lan_at(i.saturating_sub(1))
                    .ok_or("LAN must be an RFC1918 /24 host")?;
                p.v4 = Some((a, 24));
                p.prefixes.reserve(lan6(cfg.prefix, i.saturating_sub(1)));
            }
        }
        self.count = nics.len();
        if self.set_wan4(cfg.wan).is_none() {
            self.count = 0;
            return Err("invalid or overlapping WAN network");
        }
        self.gw6 = cfg.wan6.map(|(_, g)| g);
        self.ports[WAN].global.set(cfg.wan6.map(|(a, _)| a));
        self.delegate(cfg.prefix, u64::MAX, u64::MAX)
            .ok_or("IPv6 prefix history unavailable")?;
        self.clients.init(self.ports[WAN].mac, now);
        Ok(())
    }

    pub fn poll_step<D: NicDriver>(&mut self, nics: &mut [D], now: u64) {
        let mut pkt = PacketBuf::EMPTY;
        self.poll_with_buffer(nics, now, &mut pkt);
    }

    /// Keep one scratch frame across polls, including empty polls.
    pub fn poll_with_buffer<D: NicDriver>(
        &mut self,
        nics: &mut [D],
        now: u64,
        pkt: &mut PacketBuf,
    ) {
        if self.count == 0 || self.count != nics.len() || self.reboot {
            return;
        }
        self.now = self.now.max(now);
        let mut p = Poll { r: self, io: nics };
        for nic in &mut *p.io {
            nic.reclaim_tx();
        }
        if p.r.now >= p.r.tick_at {
            p.r.tick_at = p.r.now.saturating_add(100);
            p.r.errors_left = [16; MAX_PORTS];
            p.r.echoes_left = [16; MAX_PORTS];
            p.r.solicited_left = 16;
            p.r.nat.sweep(p.r.now);
            p.r.fw.sweep(p.r.now);
            for (i, nic) in p.io.iter_mut().enumerate() {
                let up = nic.poll_link(p.r.now);
                if let Some(port) = p.r.port_mut(i) {
                    if up && !port.up {
                        port.announce_at = 0;
                        port.link.restart();
                        port.global.restart();
                    } else if !up && port.up {
                        port.cache.flush(false);
                        port.cache.flush(true);
                    }
                    port.up = up;
                }
            }
            p.dhcp_tick();
            p.neighbor_tick();
        }
        'ports: for i in 0..p.r.count {
            for index in 0..RX_BURST {
                let Some(()) = p.io.get_mut(i).and_then(|nic| nic.try_rx_into(pkt)) else {
                    break;
                };
                let Some(stats) = p.r.stats.ports.get_mut(i) else {
                    break;
                };
                stats.rx = stats.rx.saturating_add(1);
                if index == 0 {
                    stats.rx_bursts = stats.rx_bursts.saturating_add(1);
                }
                if index == RX_BURST - 1 {
                    stats.rx_full = stats.rx_full.saturating_add(1);
                }
                let before = stats.drops;
                if p.receive(i, pkt).is_none()
                    && p.r.stats.ports.get(i).is_some_and(|s| s.drops == before)
                {
                    p.dropped(i);
                }
                if p.r.reboot {
                    break 'ports;
                }
            }
        }
        // A timer, a rejected descriptor, or the reboot reply can also leave
        // work to publish without another successful receive.
        for (nic, stats) in p.io.iter_mut().zip(&mut p.r.stats.ports) {
            let published = nic.flush();
            if published.rx {
                stats.rx_db = stats.rx_db.saturating_add(1);
            }
            if published.tx {
                stats.tx_db = stats.tx_db.saturating_add(1);
                if published.tx_low {
                    stats.tx_low = stats.tx_low.saturating_add(1);
                }
            }
        }
    }

    pub fn reboot_requested(&self) -> bool {
        self.reboot
    }

    pub fn active_flows(&self) -> (usize, usize) {
        (self.nat.active(self.now), self.fw.active(self.now))
    }

    pub(crate) fn links(&self) -> &[Port] {
        self.ports.get(..self.count).unwrap_or_default()
    }

    pub(crate) fn port(&self, i: usize) -> Option<&Port> {
        self.links().get(i)
    }

    pub(crate) fn port_mut(&mut self, i: usize) -> Option<&mut Port> {
        self.ports.get_mut(..self.count)?.get_mut(i)
    }

    pub(crate) fn owns(&self, ip: IpAddr) -> bool {
        self.links().iter().any(|p| p.owns(ip))
    }

    pub(crate) fn lan_host(&self, ip: IpAddr) -> bool {
        !self.owns(ip) && self.links().iter().skip(1).any(|p| p.on_link(ip))
    }

    /// Anything inside a LAN subnet, including its network and broadcast
    /// addresses, and all the IPv6 space behind this router: never a
    /// legitimate source on the WAN.
    fn lan_subnet(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(_) => self.links().iter().skip(1).any(|p| p.subnet(ip)),
            IpAddr::V6(a) => self.internal6(a),
        }
    }

    /// IPv6 space that belongs behind this router whether or not a LAN uses
    /// it at the moment: the prefix delegated now, the configured one a
    /// delegation falls back to, and every /64 a LAN has given up while
    /// its hosts may still hold addresses in it.
    pub(crate) fn internal6(&self, a: Ipv6Addr) -> bool {
        let inside = |p: Option<(Ipv6Addr, u8)>| p.is_some_and(|(base, len)| prefix6(base, a, len));
        inside(self.prefix)
            || inside(self.cfg.prefix)
            || self
                .links()
                .iter()
                .skip(1)
                .any(|p| p.prefixes.contains(a, self.now))
    }

    /// Validate the information available in an offer without changing the
    /// live address, routes, flows or neighbor cache. An ACK supplies it all.
    pub(crate) fn validate_wan4(
        &self,
        a: Ipv4Addr,
        len: Option<u8>,
        gateway: Option<Ipv4Addr>,
    ) -> Option<()> {
        if !unicast4(a)
            || self.lan_subnet(a.into())
            || gateway.is_some_and(|g| !unicast4(g) || g == a || self.lan_subnet(g.into()))
        {
            return None;
        }
        if let Some(len) = len
            && (!(1..=31).contains(&len)
                || !host4(a, len, a)
                || gateway.is_some_and(|g| !host4(a, len, g))
                || self
                    .links()
                    .iter()
                    .skip(1)
                    .filter_map(|p| p.v4)
                    .any(|(lan, l)| prefix4(lan, a, l.min(len))))
        {
            return None;
        }
        Some(())
    }

    pub(crate) fn set_wan4(&mut self, wan: Option<(Ipv4Addr, u8, Ipv4Addr)>) -> Option<()> {
        if let Some((a, len, g)) = wan {
            self.validate_wan4(a, Some(len), Some(g))?;
        }
        let new = wan.map(|(a, l, _)| (a, l));
        let gw = wan.map(|(_, _, g)| g);
        if self.ports[WAN].v4 != new || self.gw4 != gw {
            self.ports[WAN].v4 = new;
            self.gw4 = gw;
            self.nat.clear();
            self.ports[WAN].cache.flush(false);
        }
        Some(())
    }

    pub(crate) fn can_delegate(&self, prefix: Option<(Ipv6Addr, u8)>) -> bool {
        self.links()
            .iter()
            .skip(1)
            .enumerate()
            .all(|(i, p)| p.prefixes.can_assign(lan6(prefix, i), self.now))
    }

    pub(crate) fn delegate(
        &mut self,
        prefix: Option<(Ipv6Addr, u8)>,
        preferred: u64,
        valid: u64,
    ) -> Option<()> {
        if self.prefix != prefix {
            // Prepare every LAN before changing the lease or live routing
            // state. An exhausted history must never evict a valid prefix.
            let mut histories = [PrefixHistory::new(); MAX_LANS];
            for (i, p) in self.links().iter().skip(1).enumerate() {
                let h = histories.get_mut(i)?;
                *h = p.prefixes;
                h.assign(lan6(prefix, i), self.now)?;
            }
            self.prefix = prefix;
            self.fw.clear();
            for (i, (p, history)) in self
                .ports
                .iter_mut()
                .take(self.count)
                .skip(1)
                .zip(histories)
                .enumerate()
            {
                p.prefixes = history;
                p.global.set(lan6(prefix, i));
                p.cache.flush(true);
                p.announce_at = 0;
            }
            // A packet queued under the old route must not escape after the
            // destination becomes internal. Reachable gateway entries stay.
            self.ports[WAN].cache.flush_pending(true);
            // The protected LAN space outranks every learned WAN address,
            // including one in a prefix that has just been retired.
            if self.slaac.is_some_and(|(a, _)| self.internal6(a)) {
                self.slaac = None;
            }
            if self.clients.na.is_some_and(|(a, _)| self.internal6(a)) {
                self.clients.na = None;
            }
            self.choose_wan6();
        }
        self.preferred = preferred;
        self.valid = valid;
        Some(())
    }

    /// Connected prefixes take precedence over the respective WAN default,
    /// and a LAN over the WAN should both ever claim the same prefix.
    fn route(&self, dst: IpAddr) -> Option<(usize, IpAddr)> {
        let mut best = None;
        for (i, p) in self.links().iter().enumerate() {
            let len = match dst {
                IpAddr::V4(a) => {
                    let Some((own, l)) = p.v4 else { continue };
                    if !prefix4(a, own, l) {
                        continue;
                    }
                    if !host4(own, l, a) {
                        return None;
                    }
                    l
                }
                // A LAN keeps its /64 whatever the state of the router's
                // own address in it. The WAN's is on-link only through an
                // address that works.
                IpAddr::V6(a) if p.on_link(dst) || (i != WAN && p.subnet(dst)) => {
                    // The router's own address there, not usable yet or in
                    // conflict, is not a neighbor to deliver to either.
                    if p.global.assigned() == Some(a) {
                        return None;
                    }
                    64
                }
                _ => continue,
            };
            if best.is_none_or(|(l, j)| len > l || (len == l && j == WAN)) {
                best = Some((len, i));
            }
        }
        if let Some((_, i)) = best {
            if i == WAN && matches!(dst, IpAddr::V6(a) if self.internal6(a)) {
                return None;
            }
            return Some((i, dst));
        }
        let via = match dst {
            IpAddr::V4(_) => IpAddr::V4(self.gw4?),
            // What belongs behind this router and is on none of its LANs is
            // discarded (RFC 7084, WPD-5). It never leaves by the WAN, where
            // it would be read, answered in a LAN's name, or sent back.
            IpAddr::V6(a) if self.internal6(a) => return None,
            IpAddr::V6(_) => IpAddr::V6(self.gw6?),
        };
        Some((WAN, via))
    }
}

pub(crate) struct Poll<'a, const N: usize, D> {
    pub r: &'a mut RouterEngine<N>,
    io: &'a mut [D],
}

impl<const N: usize, D: NicDriver> Poll<'_, N, D> {
    pub(crate) fn dropped(&mut self, i: usize) {
        if let Some(s) = self.r.stats.ports.get_mut(i) {
            s.drops = s.drops.saturating_add(1);
        }
    }

    pub(crate) fn send(&mut self, i: usize, dest: Mac, pkt: &mut PacketBuf) -> Option<()> {
        let kind = word(pkt.bytes(), 12)?;
        let port = self.r.port(i)?;
        if !port.up || pkt.bytes().len() > usize::from(port.mtu).saturating_add(14) {
            return None;
        }
        ethernet(pkt, port.mac, dest, kind)?;
        let stats = self.r.stats.ports.get_mut(i)?;
        if self.io.get_mut(i)?.enqueue_tx(pkt) {
            stats.tx = stats.tx.saturating_add(1);
        } else {
            stats.tx_drops = stats.tx_drops.saturating_add(1);
            stats.drops = stats.drops.saturating_add(1);
            return None;
        }
        Some(())
    }

    fn receive(&mut self, i: usize, pkt: &mut PacketBuf) -> Option<()> {
        let bytes = pkt.bytes();
        let dst: Mac = read(bytes, 0)?;
        let src: Mac = read(bytes, 6)?;
        let ether = word(bytes, 12)?;
        let port = self.r.port(i)?;
        if !port.up || !unicast_mac(src) || self.r.links().iter().any(|p| p.mac == src) {
            return None;
        }
        let b = bytes.get(14..)?;
        if ether == ARP && (dst == port.mac || dst == BROADCAST) {
            return self.arp(i, src, b);
        }
        let ip = Ip::parse(ether, b)?;
        if let IpAddr::V6(a) = ip.dst
            && a.is_multicast()
        {
            if dst != multicast_mac(a) {
                return None;
            }
        } else if dst != port.mac && !(dst == BROADCAST && ether == V4 && ip.proto == UDP) {
            return None;
        }
        if !matches!(
            (ether, ip.proto),
            (V4, TCP | UDP | ICMP) | (V6, TCP | UDP | ICMP6)
        ) {
            return None;
        }
        let local = self.r.owns(ip.dst);
        if local && ip.proto == TCP && !(ether == V4 && i == WAN && port.owns(ip.dst)) {
            return self.drop_tcp();
        }
        let Some(seg) = ip.segment(b) else {
            return if local && ip.proto == TCP {
                self.drop_tcp()
            } else {
                None
            };
        };
        let data = b.get(ip.header..ip.len)?;
        if ether == V4
            && ip.proto == UDP
            && ((i == WAN && (seg.src, seg.dst) == (67, 68))
                || (i != WAN && (seg.src, seg.dst) == (68, 67)))
        {
            return self.dhcp4(i, src, ip, data.get(8..)?);
        }
        if dst == BROADCAST || self.r.owns(ip.src) {
            return None;
        }
        if ip.proto == ICMP6 && (133..=136).contains(&seg.flags) {
            return self.ndp(i, src, ip, data);
        }
        // Servers and relays answer a client on its link-local address. One
        // that is not ours cannot have been routed here from off the link.
        if i == WAN
            && ip.proto == UDP
            && (seg.src, seg.dst) == (547, 546)
            && matches!(ip.dst, IpAddr::V6(a) if port.link.ready() == Some(a))
        {
            return self.dhcp6(ip, data.get(8..)?);
        }
        let valid = match ip.src {
            IpAddr::V4(a) => unicast4(a),
            IpAddr::V6(a) => routable6(a) || (local && a.is_unicast_link_local()),
        };
        if !valid || (i != WAN && !port.on_link(ip.src)) || (i == WAN && self.r.lan_subnet(ip.src))
        {
            return if local && ip.proto == TCP {
                self.drop_tcp()
            } else {
                None
            };
        }
        if ip.proto == ICMP
            && matches!(seg.flags, 3 | 11 | 12)
            && ((i == WAN && port.owns(ip.dst))
                || (i != WAN && !local && self.r.route(ip.dst)?.0 == WAN))
        {
            pkt.truncate(ip.len.checked_add(14)?);
            return self.related4(i, ip, pkt);
        }
        let mut inbound = None;
        if ether == V4 && i == WAN && port.owns(ip.dst) {
            inbound = self.incoming4(ip, seg);
        }
        if local && inbound.is_none() {
            return self.local(i, src, ip, seg, data);
        }
        pkt.truncate(ip.len.checked_add(14)?);
        self.forward(i, src, ip, seg, inbound, pkt)
    }

    fn drop_tcp(&mut self) -> Option<()> {
        self.r.stats.local_tcp_dropped = self.r.stats.local_tcp_dropped.saturating_add(1);
        None
    }

    fn local(&mut self, i: usize, mac: Mac, ip: Ip, seg: Segment, data: &[u8]) -> Option<()> {
        match (ip.proto, seg.flags) {
            (TCP, _) => self.drop_tcp(),
            (ICMP, 8) | (ICMP6, 128) if self.r.port(i)?.owns(ip.dst) => {
                // Budgeted like errors. Each reply is as large as its request
                // and goes wherever the source address says: unlimited, a
                // flood from the WAN is returned at the uplink's expense.
                let left = self.r.echoes_left.get_mut(i)?;
                *left = left.checked_sub(1)?;
                let mut reply = frame(ip.dst, ip.src, ip.proto, 64, data)?;
                let body = reply
                    .bytes_mut()
                    .get_mut(14usize.checked_add(ip.header)?..)?;
                let new = if ip.proto == ICMP { 0 } else { 129 };
                let mut c = replace(word(body, 2)?, word(body, 0)?, u16::from(new) << 8);
                put(body, 0, &[new])?;
                // See translate(): an all-zero ICMPv4 reply sums to +0.
                if ip.proto == ICMP && c == 0 && zero_except_checksum(body) {
                    c = 0xffff;
                }
                set16(body, 2, c)?;
                self.send(i, mac, &mut reply)
            }
            (UDP, _) if i != WAN && seg.dst == MANAGEMENT_PORT && self.r.port(i)?.owns(ip.dst) => {
                let mut out = [0; 1232];
                let len = self.r.management(data.get(8..)?, &mut out)?;
                let mut reply = udp(ip.dst, ip.src, seg.dst, seg.src, out.get(..len)?)?;
                self.send(i, mac, &mut reply)
            }
            _ => None,
        }
    }

    fn incoming4(&self, ip: Ip, seg: Segment) -> Option<Inbound> {
        if ip.proto == ICMP && seg.flags != 0 {
            return None;
        }
        self.r
            .nat
            .reverse(Key::new(ip, seg, false), self.r.now, &self.r.rules)
    }

    // RFC 5508: a valid ICMP error relates to an existing flow. Never install
    // or refresh state on the strength of a quoted packet.
    fn related4(&mut self, i: usize, ip: Ip, pkt: &mut PacketBuf) -> Option<()> {
        let wan = self.r.port(WAN)?.v4?.0;
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (ip.src, ip.dst) else {
            return None;
        };
        if ip.hops <= 1 || src.is_link_local() || dst.is_link_local() || !unicast4(dst) {
            return None;
        }
        let b = pkt.bytes_mut().get_mut(14..)?;
        let (h, icmp) = b.split_at_mut_checked(20)?;
        let quoted = icmp.get_mut(8..)?;
        let (inner, seg) = Ip::quoted4(quoted)?;
        let inbound = i == WAN;
        if inner.src != ip.dst || (inner.proto == ICMP && seg.flags != if inbound { 8 } else { 0 })
        {
            return None;
        }
        let key = Key::new(inner, seg, inbound);
        let (new_ip, new_port, to) = if inbound {
            let lan = self.r.nat.related(key, self.r.now, &self.r.rules)?;
            let IpAddr::V4(addr) = lan.lan else {
                return None;
            };
            (addr, lan.port, lan.lan)
        } else {
            if inner.dst != ip.src {
                return None;
            }
            (wan, self.r.nat.public(key, self.r.now)?, ip.dst)
        };
        let (out, next) = self.r.route(to)?;
        if (out == WAN) == inbound || ip.len > usize::from(self.r.port(out)?.mtu) {
            return None;
        }
        let len = inner.len.min(quoted.len());
        translate(
            quoted.get_mut(..len)?,
            inner.proto,
            inbound,
            new_ip,
            new_port,
        )?;
        set16(icmp, 2, 0)?;
        let c = checksum(icmp);
        set16(icmp, 2, c)?;
        put(h, if inbound { 16 } else { 12 }, &new_ip.octets())?;
        set16(h, 10, 0)?;
        let c = checksum(h);
        set16(h, 10, c)?;
        decrement(ip, h)?;
        self.resolve(out, next, pkt)
    }

    fn forward(
        &mut self,
        i: usize,
        mac: Mac,
        ip: Ip,
        seg: Segment,
        inbound: Option<Inbound>,
        pkt: &mut PacketBuf,
    ) -> Option<()> {
        let dst = inbound.as_ref().map_or(ip.dst, |target| target.key.lan);
        match (ip.src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d))
                if unicast4(d)
                    && !d.is_link_local()
                    && !s.is_link_local()
                    && (i != WAN || inbound.is_some()) => {}
            (IpAddr::V6(s), IpAddr::V6(d)) if routable6(s) && routable6(d) => {}
            _ => return None,
        }
        let (out, next) = self.r.route(dst)?;
        if out == i {
            return None;
        }
        let egress = self.r.port(out)?;
        if !egress.up {
            return None;
        }
        let mtu = egress.mtu;
        let b = pkt.bytes_mut().get_mut(14..)?;
        let error = ip.hops <= 1 || ip.len > usize::from(mtu);
        if ip.src.is_ipv6() && (i == WAN || (out == WAN && !error)) {
            self.allow6(i, mac, ip, seg, b, !error)?;
        }
        if error {
            return self.error(i, mac, ip, b, mtu);
        }
        if let Some(target) = inbound {
            let IpAddr::V4(addr) = target.key.lan else {
                return None;
            };
            let port = target.key.port;
            self.r.nat.admit_inbound(target, self.r.now, seg)?;
            translate(b, ip.proto, false, addr, port)?;
        } else if out == WAN && ip.src.is_ipv4() {
            if ip.proto == ICMP && seg.flags != 8 {
                return None;
            }
            let (addr, _) = self.r.port(WAN)?.v4?;
            let key = Key::new(ip, seg, true);
            let port = self.r.nat.admit(key, self.r.now, seg, Some(mac), Some(0))?;
            translate(b, ip.proto, true, addr, port)?;
        }
        decrement(ip, b)?;
        self.resolve(out, next, pkt)
    }

    fn allow6(
        &mut self,
        i: usize,
        mac: Mac,
        ip: Ip,
        seg: Segment,
        b: &[u8],
        commit: bool,
    ) -> Option<()> {
        let outbound = i != WAN;
        if ip.proto == ICMP6 {
            let data = b.get(ip.header..ip.len)?;
            if (1..=4).contains(&seg.flags) {
                let quoted = data.get(8..)?;
                let header = quoted.first_chunk::<40>()?;
                let proto = header[6];
                if header[0] >> 4 != 6
                    || word(header, 4)? < 8
                    || !matches!(proto, TCP | UDP | ICMP6)
                {
                    return None;
                }
                let inner = Ip {
                    src: ip6(header, 8)?.into(),
                    dst: ip6(header, 24)?.into(),
                    proto,
                    hops: header[7],
                    header: 40,
                    len: quoted.len(),
                };
                if inner.src != ip.dst || (outbound && inner.dst != ip.src) {
                    return None;
                }
                let s = Segment::parse(proto, quoted.get(40..)?, true)?;
                if proto == ICMP6 && s.flags != if outbound { 129 } else { 128 } {
                    return None;
                }
                let key = Key::new(inner, s, !outbound);
                return self.r.fw.contains(key, self.r.now).then_some(());
            }
            if data.get(1) != Some(&0) || seg.flags != if outbound { 128 } else { 129 } {
                return None;
            }
        }
        let key = Key::new(ip, seg, outbound);
        let allowed = outbound
            || self
                .r
                .rules
                .iter()
                .flatten()
                .any(|r| r.lan == key.lan && r.port == key.port && r.proto == key.proto);
        if !commit {
            return (allowed || self.r.fw.contains(key, self.r.now)).then_some(());
        }
        let host = outbound.then_some(mac);
        self.r
            .fw
            .admit(key, self.r.now, seg, host, allowed.then_some(0))?;
        Some(())
    }

    fn error(&mut self, i: usize, mac: Mac, ip: Ip, b: &[u8], mtu: u16) -> Option<()> {
        if (ip.proto == ICMP6 && *b.get(40)? < 128)
            || (ip.proto == ICMP && !matches!(b.get(20)?, 0 | 8))
        {
            return None;
        }
        // Budgeted per ingress port: a flood on one cannot silence the rest.
        let left = self.r.errors_left.get_mut(i)?;
        *left = left.checked_sub(1)?;
        let p = self.r.port(i)?;
        let mut body = [0u8; 1240];
        let ttl = ip.hops <= 1;
        let (src, proto, max) = if ip.src.is_ipv4() {
            if ttl {
                body[0] = 11;
            } else {
                body[0] = 3;
                body[1] = 4;
                set16(&mut body, 6, mtu)?;
            }
            (IpAddr::V4(p.v4?.0), ICMP, 28)
        } else {
            body[0] = if ttl { 3 } else { 2 };
            if !ttl {
                set32(&mut body, 4, u32::from(mtu))?;
            }
            (
                IpAddr::V6(p.global.ready().or(p.link.ready())?),
                ICMP6,
                1232,
            )
        };
        let len = b.len().min(max);
        put(&mut body, 8, b.get(..len)?)?;
        let mut reply = frame(src, ip.src, proto, 64, body.get(..len.checked_add(8)?)?)?;
        self.send(i, mac, &mut reply)
    }
}
