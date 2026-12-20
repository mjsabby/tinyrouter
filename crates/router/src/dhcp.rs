use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::NicDriver;
use crate::engine::{Poll, WAN};
use crate::neighbor::multicast_mac;
use crate::packet::*;

const COOKIE: [u8; 4] = [99, 130, 83, 99];
const SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);
const ANY4: Ipv4Addr = Ipv4Addr::UNSPECIFIED;
const ALL4: Ipv4Addr = Ipv4Addr::BROADCAST;
/// No lease or delegation is trusted for longer than a week without the
/// server confirming it, however long a lifetime it (or a forgery) claimed.
const MAX_LEASE: u32 = 7 * 86_400;

fn until(now: u64, seconds: u32) -> u64 {
    now.saturating_add(u64::from(seconds).saturating_mul(1000))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Discover,
    Request,
    Bound,
    Renew,
    Rebind,
}

struct Timer {
    phase: Phase,
    xid: u32,
    /// The next DHCPv6 transmission opens a new exchange.
    fresh: bool,
    next: u64,
    backoff: u64,
    t1: u64,
    t2: u64,
    expires: u64,
}

impl Timer {
    const fn new() -> Self {
        Self {
            phase: Phase::Discover,
            xid: 0,
            fresh: true,
            next: 0,
            backoff: 1000,
            t1: 0,
            t2: 0,
            expires: u64::MAX,
        }
    }

    fn change(&mut self, phase: Phase, now: u64) {
        self.phase = phase;
        self.backoff = 1000;
        self.next = now;
        self.fresh = true;
        if phase == Phase::Discover {
            self.expires = u64::MAX;
        }
        if phase == Phase::Request {
            self.expires = now.saturating_add(60_000);
        }
    }

    /// `fraction` of `basis` stands in for a T2 the server left unset, and
    /// half of it for T1.
    fn bound(&mut self, now: u64, life: u32, t1: u32, t2: u32, basis: u32, fraction: (u64, u64)) {
        let (first, second) = if 0 < t1 && t1 < t2 && t2 < life {
            (t1, t2)
        } else {
            let (n, d) = fraction;
            let second = u64::from(basis)
                .saturating_mul(n)
                .checked_div(d)
                .unwrap_or(0) as u32;
            ((basis / 2).max(1), second.max(1))
        };
        self.phase = Phase::Bound;
        self.t1 = until(now, first);
        self.t2 = until(now, second);
        self.expires = until(now, life);
    }

    fn due(&mut self, now: u64) -> bool {
        if self.phase == Phase::Bound && now >= self.t1 {
            self.change(Phase::Renew, now);
        }
        if self.phase == Phase::Renew && now >= self.t2 {
            self.change(Phase::Rebind, now);
        }
        self.phase != Phase::Bound && self.next <= now
    }

    fn sent(&mut self, now: u64) {
        self.next = now.saturating_add(self.backoff);
        self.backoff = self.backoff.saturating_mul(2).min(64_000);
    }
}

#[derive(Clone, Copy)]
struct Lease {
    mac: Mac,
    expires: u64,
}

pub(crate) struct Pool([Option<Lease>; 100]);

impl Pool {
    pub const fn new() -> Self {
        Self([None; 100])
    }

    fn assign(
        &mut self,
        own: Ipv4Addr,
        mac: Mac,
        request: Option<Ipv4Addr>,
        now: u64,
    ) -> Option<Ipv4Addr> {
        let base = (own.to_bits() & !255).checked_add(100)?;
        let existing = self
            .0
            .iter()
            .position(|e| e.is_some_and(|l| l.mac == mac && l.expires > now));
        let pos = if let Some(a) = request {
            usize::try_from(a.to_bits().checked_sub(base)?).ok()?
        } else if let Some(pos) = existing {
            pos
        } else {
            // A reboot loses volatile leases. Keep the first choice stable per
            // client rather than reissuing .100 to whichever client asks first.
            let hash = mac.into_iter().fold(0usize, |h, b| {
                h.wrapping_mul(31).wrapping_add(usize::from(b))
            });
            (0..100).map(|n| hash.wrapping_add(n) % 100).find(|&i| {
                base.saturating_add(i as u32) != own.to_bits()
                    && self
                        .0
                        .get(i)
                        .is_some_and(|l| l.is_none_or(|e| e.expires <= now))
            })?
        };
        let addr = Ipv4Addr::from_bits(base.checked_add(u32::try_from(pos).ok()?)?);
        let slot = self.0.get_mut(pos)?;
        if addr == own
            || existing.is_some_and(|old| old != pos)
            || slot.is_some_and(|e| e.mac != mac && e.expires > now)
        {
            return None;
        }
        let expires = if request.is_some() {
            until(now, 3600)
        } else {
            until(now, 60).max(slot.filter(|l| l.mac == mac).map_or(0, |l| l.expires))
        };
        *slot = Some(Lease { mac, expires });
        Some(addr)
    }
}

impl Pool {
    /// The client found its address already in use. Set it aside for ten
    /// minutes instead of offering it again.
    fn decline(&mut self, own: Ipv4Addr, mac: Mac, addr: Ipv4Addr, now: u64) -> Option<()> {
        let base = (own.to_bits() & !255).checked_add(100)?;
        let pos = usize::try_from(addr.to_bits().checked_sub(base)?).ok()?;
        let slot = self.0.get_mut(pos)?;
        if slot.is_some_and(|l| l.mac == mac && l.expires > now) {
            *slot = Some(Lease {
                mac: [0; 6],
                expires: until(now, 600),
            });
        }
        Some(())
    }
}

pub(crate) struct Clients {
    four: Timer,
    server: Ipv4Addr,
    offer: Ipv4Addr,
    six: Timer,
    duid: [u8; 10],
    server6: [u8; 128],
    id_len: usize,
    offered_pd: Option<(Ipv6Addr, u8)>,
    offered_na: Option<Ipv6Addr>,
    pub na: Option<(Ipv6Addr, u64)>,
}

impl Clients {
    pub const fn new() -> Self {
        Self {
            four: Timer::new(),
            server: ANY4,
            offer: ANY4,
            six: Timer::new(),
            duid: [0; 10],
            server6: [0; 128],
            id_len: 0,
            offered_pd: None,
            offered_na: None,
            na: None,
        }
    }

    pub fn init(&mut self, [a, b, c, d, e, f]: Mac, now: u64) {
        self.duid = [0, 3, 0, 1, a, b, c, d, e, f];
        self.four.change(Phase::Discover, now);
        self.six.change(Phase::Discover, now);
    }
}

#[derive(Default)]
struct Options4 {
    msg: u8,
    server: Option<Ipv4Addr>,
    requested: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    prefix: Option<u8>,
    life: Option<u32>,
    t1: u32,
    t2: u32,
}

fn options4(mut b: &[u8]) -> Option<Options4> {
    let mut options = Options4::default();
    loop {
        let (&kind, rest) = b.split_first()?;
        b = rest;
        match kind {
            0 => continue,
            255 => return Some(options),
            _ => {}
        }
        let (&size, rest) = b.split_first()?;
        let (value, rest) = rest.split_at_checked(usize::from(size))?;
        match kind {
            1 => {
                let mask = long(value, 0)?;
                if mask.count_ones() != mask.leading_ones() {
                    return None;
                }
                options.prefix = Some(mask.leading_ones() as u8);
            }
            3 => options.gateway = Some(ip4(value, 0)?),
            50 => options.requested = Some(ip4(value, 0)?),
            51 => options.life = Some(long(value, 0)?),
            53 => options.msg = *value.first()?,
            54 => options.server = Some(ip4(value, 0)?),
            58 => options.t1 = long(value, 0)?,
            59 => options.t2 = long(value, 0)?,
            _ => {}
        }
        b = rest;
    }
}

fn bootp(op: u8, mac: Mac, xid: u32, msg: u8) -> Option<[u8; 300]> {
    let mut b = [0; 300];
    put(&mut b, 0, &[op, 1, 6, 0])?;
    set32(&mut b, 4, xid)?;
    put(&mut b, 28, &mac)?;
    put(&mut b, 236, &COOKIE)?;
    put(&mut b, 240, &[53, 1, msg])?;
    Some(b)
}

fn take6<'a>(data: &mut &'a [u8]) -> Option<(u16, &'a [u8])> {
    let tag = word(data, 0)?;
    let len = usize::from(word(data, 2)?);
    let (value, rest) = data.get(4..)?.split_at_checked(len)?;
    *data = rest;
    Some((tag, value))
}

fn option6(mut data: &[u8], code: u16) -> Option<&[u8]> {
    let mut found = None;
    while !data.is_empty() {
        let (tag, value) = take6(&mut data)?;
        if tag == code && found.replace(value).is_some() {
            return None;
        }
    }
    found
}

fn append6(buf: &mut [u8], at: &mut usize, code: u16, value: &[u8]) -> Option<()> {
    let b = buf.get_mut(*at..)?;
    set16(b, 0, code)?;
    set16(b, 2, u16::try_from(value.len()).ok()?)?;
    put(b, 4, value)?;
    *at = at.checked_add(4)?.checked_add(value.len())?;
    Some(())
}

fn ia_addr(data: &[u8]) -> Option<(Ipv6Addr, u32)> {
    let ia = option6(data, 3)?;
    if long(ia, 0)? != 2 {
        return None;
    }
    let value = option6(ia.get(12..)?, 5)?;
    let a = ip6(value, 0)?;
    let valid = long(value, 20)?;
    (routable6(a) && long(value, 16)? <= valid && valid > 0).then_some((a, valid))
}

impl<const N: usize, D: NicDriver> Poll<'_, N, D> {
    pub(crate) fn dhcp_tick(&mut self) {
        let now = self.r.now;
        if self.r.cfg.dhcp4 {
            if self.r.clients.four.expires <= now {
                self.r.clients.four.change(Phase::Discover, now);
                self.r.set_wan4(self.r.cfg.wan);
            }
            if self.r.clients.four.due(now) && self.r.port(WAN).is_some_and(|p| p.up) {
                self.send4();
            }
        }
        if self.r.cfg.dhcp6 {
            if self.r.clients.na.is_some_and(|(_, t)| t <= now) {
                self.r.clients.na = None;
                self.r.choose_wan6();
            }
            if self.r.clients.six.expires <= now {
                self.restart6();
            }
            if self.r.clients.six.due(now)
                && self
                    .r
                    .port(WAN)
                    .is_some_and(|p| p.up && p.link.ready().is_some())
            {
                self.send6();
            }
        }
    }

    fn send4(&mut self) -> Option<()> {
        // A fresh random transaction ID for every transmission, except the
        // REQUEST that must echo the ID of the OFFER it accepts.
        if self.r.clients.four.phase != Phase::Request {
            self.r.clients.four.xid = self.r.rng.u32();
        }
        let p = self.r.port(WAN)?;
        let c = &self.r.clients;
        let phase = c.four.phase;
        let mut b = bootp(
            1,
            p.mac,
            c.four.xid,
            if phase == Phase::Discover { 1 } else { 3 },
        )?;
        let src = if matches!(phase, Phase::Renew | Phase::Rebind) {
            p.v4?.0
        } else {
            ANY4
        };
        let dst = if phase == Phase::Renew {
            c.server
        } else {
            ALL4
        };
        if src.is_unspecified() {
            b[10] = 0x80;
        }
        put(&mut b, 12, &src.octets())?;
        put(&mut b, 243, &[61, 7, 1])?;
        put(&mut b, 246, &p.mac)?;
        put(&mut b, 252, &[55, 6, 1, 3, 6, 51, 58, 59, 255])?;
        if phase == Phase::Request {
            put(&mut b, 260, &[50, 4])?;
            put(&mut b, 262, &c.offer.octets())?;
            put(&mut b, 266, &[54, 4])?;
            put(&mut b, 268, &c.server.octets())?;
            b[272] = 255;
        }
        let mut pkt = udp(src.into(), dst.into(), 68, 67, &b)?;
        let direct = p.on_link(dst.into());
        self.r.clients.four.sent(self.r.now);
        if dst == ALL4 {
            self.send(WAN, BROADCAST, &mut pkt)
        } else {
            self.resolve(WAN, if direct { dst } else { self.r.gw4? }.into(), &mut pkt)
        }
    }

    pub(crate) fn dhcp4(&mut self, i: usize, mac: Mac, ip: Ip, b: &[u8]) -> Option<()> {
        let p = self.r.port(i)?;
        if read::<2>(b, 1)? != [1, 6] || read::<4>(b, 236)? != COOKIE {
            return None;
        }
        let chaddr = read::<6>(b, 28)?;
        let xid = long(b, 4)?;
        let opts = options4(b.get(240..)?)?;
        let now = self.r.now;
        if i != WAN {
            let own = p.v4?.0;
            if chaddr != mac
                || b.first() != Some(&1)
                || b.get(3) != Some(&0)
                || ip4(b, 24)? != ANY4
                || !matches!(opts.msg, 1 | 3 | 4)
                || opts.server.is_some_and(|s| s != own)
                || (ip.dst != ALL4 && ip.dst != own)
            {
                return None;
            }
            if opts.msg == 4 {
                let leases = &mut self.r.port_mut(i)?.leases;
                return leases.decline(own, mac, opts.requested?, now);
            }
            let req = if opts.msg == 3 {
                Some(
                    opts.requested
                        .or_else(|| ip4(b, 12).filter(|a| !a.is_unspecified()))?,
                )
            } else {
                None
            };
            let addr = self.r.port_mut(i)?.leases.assign(own, mac, req, now);
            let msg = if opts.msg == 1 {
                addr?;
                2
            } else if addr.is_some() {
                5
            } else {
                6
            };
            let mut answer = bootp(2, mac, xid, msg)?;
            put(&mut answer, 16, &addr.unwrap_or(ANY4).octets())?;
            put(&mut answer, 20, &own.octets())?;
            put(&mut answer, 243, &[54, 4])?;
            put(&mut answer, 245, &own.octets())?;
            put(&mut answer, 249, &[1, 4, 255, 255, 255, 0, 3, 4])?;
            put(&mut answer, 257, &own.octets())?;
            put(&mut answer, 261, &[6, 8])?;
            put(&mut answer, 263, &self.r.cfg.dns[0].octets())?;
            put(&mut answer, 267, &self.r.cfg.dns[1].octets())?;
            put(&mut answer, 271, &[51, 4, 0, 0, 14, 16, 255])?;
            return self.send(
                i,
                BROADCAST,
                &mut udp(own.into(), ALL4.into(), 67, 68, &answer)?,
            );
        }
        let server = opts.server?;
        let c = &self.r.clients;
        if !self.r.cfg.dhcp4
            || chaddr != p.mac
            || b.first() != Some(&2)
            || xid != c.four.xid
            || !unicast4(server)
            || matches!(c.four.phase, Phase::Request | Phase::Renew) && c.server != server
        {
            return None;
        }
        // Where a genuine reply can be addressed. A renewal is answered at
        // the leased address. Before a lease the request carried the
        // broadcast flag; if the WAN nevertheless has an address (a static
        // fallback), only a broadcast is accepted, because a datagram routed
        // to that address from anywhere could otherwise pose as a server.
        let held = p.v4.map(|(a, _)| a);
        let addressed = match c.four.phase {
            Phase::Discover | Phase::Request => ip.dst == ALL4 || held.is_none(),
            Phase::Renew | Phase::Rebind => held.is_some_and(|a| ip.dst == a),
            Phase::Bound => false,
        };
        if !addressed {
            return None;
        }
        let yi = ip4(b, 16)?;
        match (c.four.phase, opts.msg) {
            (Phase::Discover, 2) => {
                if opts.life.is_some_and(|life| life < 4) {
                    return None;
                }
                self.r.validate_wan4(yi, opts.prefix, opts.gateway)?;
                self.r.clients.server = server;
                self.r.clients.offer = yi;
                self.r.clients.four.change(Phase::Request, now);
                self.send4()
            }
            (Phase::Request | Phase::Renew | Phase::Rebind, 5) => {
                let initial = c.four.phase == Phase::Request;
                let addr = if initial {
                    if yi != c.offer {
                        return None;
                    }
                    yi
                } else {
                    // A renewal confirms the lease; it cannot move it.
                    let held = held?;
                    if !yi.is_unspecified() && yi != held {
                        return None;
                    }
                    held
                };
                let len = if let Some(len) = opts.prefix {
                    len
                } else if initial {
                    return None;
                } else {
                    p.v4?.1
                };
                let gateway = if initial {
                    opts.gateway?
                } else {
                    opts.gateway.or(self.r.gw4)?
                };
                let life = opts.life?;
                if life < 4 {
                    return None;
                }
                let life = life.min(MAX_LEASE);
                self.r.set_wan4(Some((addr, len, gateway)))?;
                self.r.clients.server = server;
                let timer = &mut self.r.clients.four;
                timer.bound(now, life, opts.t1, opts.t2, life, (7, 8));
                Some(())
            }
            (Phase::Request | Phase::Renew | Phase::Rebind, 6) => {
                self.r.clients.four.change(Phase::Discover, now);
                self.r.set_wan4(self.r.cfg.wan)
            }
            _ => None,
        }
    }

    fn send6(&mut self) -> Option<()> {
        let src = self.r.port(WAN)?.link.ready()?;
        // A random transaction ID per exchange; retransmissions repeat it.
        if self.r.clients.six.fresh {
            self.r.clients.six.xid = self.r.rng.u32();
            self.r.clients.six.fresh = false;
        }
        let c = &self.r.clients;
        let msg = match c.six.phase {
            Phase::Discover => 1,
            Phase::Request => 3,
            Phase::Renew => 5,
            Phase::Rebind => 6,
            Phase::Bound => return None,
        };
        let mut b = [0; 320];
        set32(&mut b, 0, c.six.xid)?;
        b[0] = msg;
        let mut at = 4;
        append6(&mut b, &mut at, 1, &c.duid)?;
        if matches!(msg, 3 | 5) {
            append6(&mut b, &mut at, 2, c.server6.get(..c.id_len)?)?;
        }
        append6(&mut b, &mut at, 8, &[0, 0])?;
        append6(&mut b, &mut at, 6, &[0, 23])?;
        let mut pd = [0; 41];
        pd[3] = 1;
        let mut len = 12;
        if msg != 1
            && let Some((a, bits)) = c.offered_pd
        {
            put(&mut pd, 12, &[0, 26, 0, 25])?;
            pd[24] = bits;
            put(&mut pd, 25, &a.octets())?;
            len = 41;
        }
        append6(&mut b, &mut at, 25, pd.get(..len)?)?;
        if self.r.cfg.request_na {
            let mut ia = [0; 40];
            ia[3] = 2;
            let mut len = 12;
            if msg != 1
                && let Some(addr) = c.offered_na
            {
                put(&mut ia, 12, &[0, 5, 0, 24])?;
                put(&mut ia, 16, &addr.octets())?;
                len = 40;
            }
            append6(&mut b, &mut at, 3, ia.get(..len)?)?;
        }
        self.r.clients.six.sent(self.r.now);
        self.send(
            WAN,
            multicast_mac(SERVERS),
            &mut udp(src.into(), SERVERS.into(), 546, 547, b.get(..at)?)?,
        )
    }

    fn restart6(&mut self) -> Option<()> {
        // Every LAN reserves its fallback and already owns a history slot
        // for its active prefix, so withdrawal cannot exhaust the history.
        self.r.delegate(self.r.cfg.prefix, u64::MAX, u64::MAX)?;
        let c = &mut self.r.clients;
        c.six.change(Phase::Discover, self.r.now);
        c.offered_pd = None;
        c.offered_na = None;
        c.na = None;
        self.r.choose_wan6();
        Some(())
    }

    pub(crate) fn dhcp6(&mut self, ip: Ip, b: &[u8]) -> Option<()> {
        let IpAddr::V6(src) = ip.src else { return None };
        let now = self.r.now;
        let opts = b.get(4..)?;
        let server = option6(opts, 2)?;
        let c = &self.r.clients;
        // Nothing answers an exchange that has not been opened. Until its
        // first transmission the transaction ID is not yet a random one.
        if !self.r.cfg.dhcp6
            || c.six.fresh
            || !src.is_unicast_link_local()
            || !(2..=128).contains(&server.len())
            || option6(opts, 1)? != c.duid
            || (long(b, 0)? ^ c.six.xid) & 0xff_ffff != 0
            || matches!(c.six.phase, Phase::Request | Phase::Renew)
                && c.server6.get(..c.id_len)? != server
        {
            return None;
        }
        let message = *b.first()?;
        if !matches!(
            (c.six.phase, message),
            (Phase::Discover, 2) | (Phase::Request | Phase::Renew | Phase::Rebind, 7)
        ) {
            return None;
        }
        let ia = option6(opts, 25);
        if let Some(ia) = ia
            && long(ia, 0)? != 1
        {
            return None;
        }
        for group in [Some(opts), ia.and_then(|v| v.get(12..))]
            .into_iter()
            .flatten()
        {
            if let Some(status) = option6(group, 13) {
                match word(status, 0)? {
                    0 => {}
                    3 | 6 if message == 7 => {
                        return self.restart6();
                    }
                    _ => return None,
                }
            }
        }
        let ia = ia?;
        let mut sub = ia.get(12..)?;
        let mut chosen = None;
        let mut withdrawn = false;
        while !sub.is_empty() {
            let (kind, pd) = take6(&mut sub)?;
            if kind != 26 {
                continue;
            }
            let (preferred, valid) = (long(pd, 0)?, long(pd, 4)?);
            let bits = *pd.get(8)?;
            let a = ip6(pd, 9)?;
            if !(1..=64).contains(&bits)
                || !routable6(a)
                || preferred > valid
                || a.to_bits().trailing_zeros() < 128u32.saturating_sub(u32::from(bits))
            {
                continue;
            }
            if valid == 0 {
                withdrawn |= self.r.prefix == Some((a, bits));
            } else if valid >= 4 && chosen.is_none_or(|(_, _, p, _)| preferred > p) {
                chosen = Some((a, bits, preferred, valid));
            }
        }
        let Some((a, bits, preferred, valid)) = chosen else {
            if withdrawn && message == 7 {
                return self.restart6();
            }
            return None;
        };
        let valid = valid.min(MAX_LEASE);
        let preferred = preferred.min(valid);
        let na = self.r.cfg.request_na.then(|| ia_addr(opts)).flatten();
        if na.is_some_and(|(addr, _)| self.r.internal6(addr))
            || [
                self.r.cfg.wan6.map(|v| v.0),
                self.r.slaac.map(|v| v.0),
                na.map(|v| v.0),
            ]
            .into_iter()
            .flatten()
            .any(|w| prefix6(w, a, bits))
        {
            return None;
        }
        let offer = Some((a, bits));
        if !self.r.can_delegate(offer) {
            return None;
        }
        match (self.r.clients.six.phase, message) {
            (Phase::Discover, 2) => {
                let c = &mut self.r.clients;
                c.offered_pd = offer;
                c.offered_na = na.map(|(addr, _)| addr);
                put(&mut c.server6, 0, server)?;
                c.id_len = server.len();
                c.six.change(Phase::Request, now);
                self.send6()
            }
            (Phase::Request | Phase::Renew | Phase::Rebind, 7) => {
                let (t1, t2) = (long(ia, 4)?, long(ia, 8)?);
                self.r
                    .delegate(offer, until(now, preferred), until(now, valid))?;
                let c = &mut self.r.clients;
                put(&mut c.server6, 0, server)?;
                c.id_len = server.len();
                c.offered_pd = offer;
                c.offered_na = na.map(|(addr, _)| addr);
                c.na = na.map(|(addr, life)| (addr, until(now, life.min(MAX_LEASE))));
                // RFC 8415 21.21: unset T1/T2 default to 0.5 and 0.8 of the
                // preferred lifetime, so renewal precedes deprecation.
                let basis = if preferred == 0 { valid } else { preferred };
                c.six.bound(now, valid, t1, t2, basis, (4, 5));
                self.r.choose_wan6();
                Some(())
            }
            _ => None,
        }
    }
}
