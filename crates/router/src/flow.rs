use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::crypto::siphash;
use crate::packet::{ICMP, ICMP6, Ip, Mac, Segment, TCP, UDP};

pub const FIRST_DYNAMIC: u16 = 49152;
pub const MAX_FLOWS: usize = 16384;
pub const MAX_RULES: usize = 32;
/// Slots examined per lookup: bounded work per packet even at saturation.
const PROBES: usize = 64;
/// How far beyond the LAN host's own numbers a WAN segment may point and
/// still be believed: an acknowledgment of its SYN, a reset, a FIN.
const ACK_WINDOW: u32 = 1 << 16;
const RST_WINDOW: u32 = 1 << 16;
const FIN_WINDOW: u32 = 1 << 22;
/// How long the LAN host of an established flow must have been silent
/// before a share that is spent may take that flow back.
const IDLE: u64 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub proto: u8,
    pub public: u16,
    pub lan: IpAddr,
    pub port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Key {
    pub proto: u8,
    pub lan: IpAddr,
    pub port: u16,
    pub remote: IpAddr,
    pub service: u16,
}

fn wide(addr: IpAddr) -> [u64; 2] {
    let n = match addr {
        IpAddr::V4(a) => u128::from(a.to_bits()),
        IpAddr::V6(a) => a.to_bits(),
    };
    [(n >> 64) as u64, n as u64]
}

/// The network a remote peer is counted with: its IPv4 /24 or IPv6 /48.
fn network(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V4(a) => Ipv4Addr::from_bits(a.to_bits() & !0xff).into(),
        IpAddr::V6(a) => Ipv6Addr::from_bits(a.to_bits() & !(u128::MAX >> 48)).into(),
    }
}

impl Key {
    pub fn new(ip: Ip, seg: Segment, outbound: bool) -> Self {
        let (lan, remote) = if outbound {
            (ip.src, ip.dst)
        } else {
            (ip.dst, ip.src)
        };
        let (port, service) = if outbound || matches!(ip.proto, ICMP | ICMP6) {
            (seg.src, seg.dst)
        } else {
            (seg.dst, seg.src)
        };
        Self {
            proto: ip.proto,
            lan,
            port,
            remote,
            service,
        }
    }

    /// Keyed, so that nobody outside can compute where a flow lands. The
    /// mapping index (visible as the public port) uses a separate domain.
    fn hash(self, secret: [u64; 2], mapping: bool) -> usize {
        let head = u64::from(mapping) << 40
            | u64::from(self.proto) << 32
            | u64::from(self.port) << 16
            | u64::from(self.service);
        // Both IPv4 addresses fit in one word. Keep the full tuple and
        // mapping domain without hashing the padding of two IPv6 addresses.
        if let (IpAddr::V4(lan), IpAddr::V4(remote)) = (self.lan, self.remote) {
            let addresses = u64::from(lan.to_bits()) << 32 | u64::from(remote.to_bits());
            return siphash(secret, [head, addresses]) as usize;
        }
        let ([a, b], [c, d]) = (wide(self.lan), wide(self.remote));
        siphash(secret, [head, a, b, c, d]) as usize
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Syn { from_lan: bool, answered: bool },
    Open,
    Closing,
}

#[derive(Clone, Copy)]
struct Entry {
    key: Key,
    public: u16,
    state: State,
    expires: u64,
    from_wan: bool,
    awaiting_lan: bool,
    /// The side that did not create the flow has sent something.
    replied: bool,
    lan_fin: bool,
    wan_fin: bool,
    /// The LAN host's latest acknowledgment number, once it has sent one.
    lan_ack: Option<u32>,
    /// Sequence number following the LAN host's SYN or SYN-ACK.
    lan_isn: u32,
    /// Whose share this flow is charged to: the bucket of the LAN host that
    /// opened it, or of the remote network if it was opened from the WAN.
    owner: u8,
}

// Probing reads whole slots. PERFORMANCE.md counts on their size.
const _: () = assert!(size_of::<Option<Entry>>() == 72);

impl Entry {
    fn ttl(&self) -> u64 {
        if self.awaiting_lan {
            return 10_000;
        }
        Self::lifetime(self.key.proto, self.state)
    }

    fn lifetime(proto: u8, state: State) -> u64 {
        match (proto, state) {
            (TCP, State::Syn { .. }) => 60_000,
            (TCP, State::Open) => 3_600_000,
            (TCP, State::Closing) => 30_000,
            (UDP, _) => 120_000,
            _ => 30_000,
        }
    }

    /// When the LAN host last sent on this flow. Before it has: when the
    /// flow was opened from the WAN. Once it is closed: when it closed.
    fn seen(&self) -> u64 {
        self.expires.saturating_sub(self.ttl())
    }

    /// Established flows in use are never displaced. A TCP flow counts from
    /// its handshake until the LAN host starts to close it: connections
    /// that a peer opened and abandoned do not keep that standing once the
    /// host has given up on them. A forwarded UDP flow can be recreated by
    /// its rule at any time, so it never needs that protection, and a
    /// spoofed sender could otherwise earn it with two datagrams.
    fn established(&self) -> bool {
        match self.key.proto {
            TCP => matches!(self.state, State::Open) && !self.lan_fin,
            UDP => self.replied && !self.from_wan,
            _ => false,
        }
    }

    /// A flow lives for as long as its state allows, counted from the last
    /// packet of its LAN host. What arrives from the WAN can change that
    /// state, and so end the flow or give an answered handshake its hour,
    /// but never restarts the count: a remote peer cannot hold state open,
    /// or keep it looking busy, on its own. A closed flow lingers once.
    fn touch(&mut self, now: u64, seg: Segment, outbound: bool) {
        let before = self.state;
        if outbound {
            self.awaiting_lan = false;
            self.replied |= self.from_wan;
            if self.key.proto == TCP {
                self.track(seg, true);
            }
            if before != State::Closing {
                self.expires = now.saturating_add(self.ttl());
            }
            return;
        }
        if self.awaiting_lan {
            // Repeated inbound SYNs/datagrams cannot keep an unanswered forward alive.
            if self.expires == 0 {
                self.expires = now.saturating_add(self.ttl());
            }
            return;
        }
        self.replied |= !self.from_wan;
        if self.key.proto != TCP {
            return;
        }
        self.track(seg, false);
        if self.state != before {
            let since = match self.state {
                State::Closing => now,
                _ => self.expires.saturating_sub(Self::lifetime(TCP, before)),
            };
            self.expires = since.saturating_add(self.ttl());
        }
    }

    /// The LAN host is trusted about its own endpoint. The WAN side can be
    /// forged by anyone who guesses the addresses and ports, so what it says
    /// counts only where it agrees with numbers the LAN host itself sent.
    fn track(&mut self, seg: Segment, outbound: bool) {
        let f = seg.flags;
        let acks_syn = seg.ack.wrapping_sub(self.lan_isn) < ACK_WINDOW;
        let reset = if outbound {
            if f & 2 != 0 {
                self.lan_isn = seg.seq.wrapping_add(1);
            }
            if f & 0x10 != 0 {
                self.lan_ack = Some(seg.ack);
            }
            self.lan_fin |= f & 1 != 0;
            f & 4 != 0
        } else {
            let ack = self.lan_ack;
            let near = |window| ack.is_some_and(|ack| seg.seq.wrapping_sub(ack) < window);
            // A refused SYN is reset with an acknowledgment of that SYN.
            let refusal = f & 0x10 != 0
                && acks_syn
                && matches!(self.state, State::Syn { from_lan: true, .. });
            self.wan_fin |= f & 1 != 0 && near(FIN_WINDOW);
            f & 4 != 0 && (refusal || near(RST_WINDOW))
        };
        if reset || (self.lan_fin && self.wan_fin) {
            self.state = State::Closing;
        } else if let State::Syn { from_lan, answered } = &mut self.state {
            if outbound != *from_lan && f & 0x12 == 0x12 {
                *answered = true;
            } else if outbound == *from_lan
                && *answered
                && f & 0x12 == 0x10
                && (outbound || acks_syn)
            {
                self.state = State::Open;
            }
        }
    }
}

/// Whose flows may be displaced to make room for a new one.
#[derive(Clone, Copy)]
enum Scope {
    Any,
    /// Opened from the WAN: the inbound share is spent.
    Inbound,
    /// Opened from the remote network in this bucket: its part of the
    /// inbound share is spent.
    Source(u8),
    /// Opened by the LAN host in this bucket: its own share is spent.
    Host(u8),
}

#[derive(Clone, Copy)]
struct Mapping {
    ip: Ipv4Addr,
    port: u16,
    proto: u8,
    peers: u16,
}

/// A dynamic reply has a verified peer slot. A static rule only names a
/// destination and still needs normal admission after forwarding checks.
pub struct Inbound {
    pub key: Key,
    public: u16,
    slot: Option<usize>,
}

/// The firewall uses only the peer table (M=0). NAT adds a separate
/// endpoint-independent address/port map, indexed in reverse by public port.
pub struct Table<const N: usize, const M: usize = 0> {
    slots: [Option<Entry>; N],
    mappings: [Option<Mapping>; M],
    /// Flows opened by each LAN host, in keyed buckets.
    hosts: [u16; 256],
    /// Flows opened from each remote network, in keyed buckets.
    sources: [u16; 256],
    secret: [u64; 2],
    inbound: usize,
    cursor: usize,
    pub admissions: u64,
    pub expirations: u64,
}

impl<const N: usize, const M: usize> Table<N, M> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            mappings: [None; M],
            hosts: [0; 256],
            sources: [0; 256],
            secret: [0; 2],
            inbound: 0,
            cursor: 0,
            admissions: 0,
            expirations: 0,
        }
    }

    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.mappings.fill(None);
        self.hosts.fill(0);
        self.sources.fill(0);
        self.inbound = 0;
    }

    /// Positions depend on the key, so changing it empties the table.
    pub fn rekey(&mut self, secret: [u64; 2]) {
        self.clear();
        self.secret = secret;
    }

    pub fn active(&self, now: u64) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|e| e.expires > now)
            .count()
    }

    pub fn remove_rule(&mut self, rule: Rule, now: u64) {
        for i in 0..N {
            if self.slots.get(i).is_some_and(|slot| {
                slot.is_some_and(|e| {
                    e.key.lan == rule.lan && e.key.port == rule.port && e.key.proto == rule.proto
                })
            }) {
                self.retire(i, now);
            }
        }
    }

    /// A LAN host is its Ethernet address, however many source addresses
    /// it sends from: an IPv6 host has several, and anyone can take more.
    fn host(&self, mac: Mac) -> u8 {
        let [a, b, c, d, e, f] = mac;
        siphash(self.secret, [u64::from_be_bytes([0, 0, a, b, c, d, e, f])]) as u8
    }

    /// A remote peer is its network: one address is as easy to change as
    /// a port. Hashed over three words, apart from hosts and flow keys.
    fn source(&self, remote: IpAddr) -> u8 {
        let [a, b] = wide(network(remote));
        siphash(self.secret, [a, b, 0]) as u8
    }

    /// New flows from the WAN may hold a quarter of the table.
    fn inbound_share() -> usize {
        (N / 4).max(1)
    }

    /// One remote network (bucket) may hold a quarter of that quarter,
    /// though never fewer than 16 flows. Shares are enforced within a probe
    /// window, where a much smaller one would often have no flow to return.
    fn source_share() -> usize {
        (N / 16).max(16)
    }

    /// Any one LAN host (bucket) may hold a quarter of the table, though
    /// never fewer than 16 flows.
    fn host_share() -> usize {
        (N / 4).max(16)
    }

    fn spent(&self, scope: Scope) -> bool {
        let reached = |counts: &[u16; 256], owner: u8, share: usize| {
            counts
                .get(usize::from(owner))
                .is_some_and(|held| usize::from(*held) >= share)
        };
        match scope {
            Scope::Any => false,
            Scope::Inbound => self.inbound >= Self::inbound_share(),
            Scope::Source(owner) => reached(&self.sources, owner, Self::source_share()),
            Scope::Host(owner) => reached(&self.hosts, owner, Self::host_share()),
        }
    }

    fn retire(&mut self, i: usize, now: u64) {
        let Some(Some(entry)) = self.slots.get_mut(i) else {
            return;
        };
        if entry.expires == 0 {
            return;
        }
        if entry.expires <= now {
            self.expirations = self.expirations.saturating_add(1);
        }
        entry.expires = 0;
        let (owner, from_wan, public) = (usize::from(entry.owner), entry.from_wan, entry.public);
        let counts = if from_wan {
            self.inbound = self.inbound.saturating_sub(1);
            &mut self.sources
        } else {
            &mut self.hosts
        };
        if let Some(count) = counts.get_mut(owner) {
            *count = count.saturating_sub(1);
        }
        if let Some(port) = public.checked_sub(FIRST_DYNAMIC)
            && let Some(Some(mapping)) = self.mappings.get_mut(usize::from(port))
        {
            mapping.peers = mapping.peers.saturating_sub(1);
        }
    }

    // Lookups enforce expiry immediately. Amortize releasing idle mappings
    // and reclaiming the quotas across timer ticks, not packet arrivals.
    pub fn sweep(&mut self, now: u64) {
        for _ in 0..N.min(512) {
            let i = self.cursor;
            if self
                .slots
                .get(i)
                .is_some_and(|e| e.is_some_and(|e| e.expires != 0 && e.expires <= now))
            {
                self.retire(i, now);
            }
            self.cursor = if i.saturating_add(1) >= N {
                0
            } else {
                i.saturating_add(1)
            };
        }
    }

    fn bind(&mut self, key: Key) -> Option<u16> {
        let IpAddr::V4(ip) = key.lan else { return None };
        let start = Key {
            remote: Ipv4Addr::UNSPECIFIED.into(),
            service: 0,
            ..key
        }
        .hash(self.secret, true);
        let mut free = None;
        for delta in 0..M.min(PROBES) {
            let i = start.wrapping_add(delta).checked_rem(M)?;
            match self.mappings.get_mut(i)? {
                Some(m) if m.peers == 0 => {
                    free.get_or_insert(i);
                }
                Some(m) if m.ip == ip && m.proto == key.proto && m.port == key.port => {
                    m.peers = m.peers.checked_add(1)?;
                    return FIRST_DYNAMIC.checked_add(u16::try_from(i).ok()?);
                }
                Some(_) => {}
                None => {
                    free.get_or_insert(i);
                    break;
                }
            }
        }
        let i = free?;
        let port = FIRST_DYNAMIC.checked_add(u16::try_from(i).ok()?)?;
        *self.mappings.get_mut(i)? = Some(Mapping {
            ip,
            port: key.port,
            proto: key.proto,
            peers: 1,
        });
        Some(port)
    }

    // Expired entries are tombstones. Limit work per packet even at saturation.
    fn find(&self, key: Key, now: u64) -> Option<(usize, bool)> {
        let mut vacant = None;
        let start = key.hash(self.secret, false);
        for delta in 0..N.min(PROBES) {
            let i = start.wrapping_add(delta).checked_rem(N)?;
            match self.slots.get(i)? {
                Some(e) if e.expires > now && e.key == key => return Some((i, true)),
                Some(e) if e.expires > now => continue,
                Some(_) => {
                    vacant.get_or_insert(i);
                }
                None => return Some((vacant.unwrap_or(i), false)),
            }
        }
        vacant.map(|i| (i, false))
    }

    /// The flow in this key's probe window that gives way to it within
    /// `scope`: the least recently active one that is not established.
    /// Failing that, a share that is spent takes back an established flow
    /// whose LAN host has been silent for `IDLE`: the inbound share any of
    /// its own, a remote network or a LAN host only one of the same network
    /// or address, so that neighbors in a bucket lose nothing that works.
    /// A full probe window alone never displaces an established flow.
    fn displace(&self, key: Key, now: u64, scope: Scope) -> Option<usize> {
        let start = key.hash(self.secret, false);
        let mut oldest: Option<(bool, u64, usize)> = None;
        for delta in 0..N.min(PROBES) {
            let i = start.wrapping_add(delta).checked_rem(N)?;
            let Some(Some(e)) = self.slots.get(i) else {
                continue;
            };
            let member = match scope {
                Scope::Any => true,
                Scope::Inbound => e.from_wan,
                Scope::Source(owner) => e.from_wan && e.owner == owner,
                Scope::Host(owner) => !e.from_wan && e.owner == owner,
            };
            if e.expires <= now || !member {
                continue;
            }
            let (established, seen) = (e.established(), e.seen());
            let kin = || match scope {
                Scope::Any => false,
                Scope::Inbound => true,
                Scope::Source(_) => network(e.key.remote) == network(key.remote),
                Scope::Host(_) => e.key.lan == key.lan,
            };
            if established && (now.saturating_sub(seen) < IDLE || !kin()) {
                continue;
            }
            if oldest.is_none_or(|(rank, t, _)| (established, seen) < (rank, t)) {
                oldest = Some((established, seen, i));
            }
        }
        oldest.map(|(_, _, i)| i)
    }

    pub fn contains(&self, key: Key, now: u64) -> bool {
        matches!(self.find(key, now), Some((_, true)))
    }

    pub fn public(&self, key: Key, now: u64) -> Option<u16> {
        let (i, true) = self.find(key, now)? else {
            return None;
        };
        Some(self.slots.get(i)?.as_ref()?.public)
    }

    /// A quoted packet needs a live peer even when a static rule exists.
    pub fn related(&self, key: Key, now: u64, rules: &[Option<Rule>]) -> Option<Key> {
        let target = self.reverse(key, now, rules)?;
        if target.slot.is_none() && self.public(target.key, now)? != target.public {
            return None;
        }
        Some(target.key)
    }

    /// `host` is the Ethernet address a packet from the LAN came from, None
    /// for one from the WAN. `create` is None for return-only traffic, zero
    /// for a dynamic port, or a reserved port for a static forward. The
    /// dynamic port is a reverse index.
    pub fn admit(
        &mut self,
        key: Key,
        now: u64,
        seg: Segment,
        host: Option<Mac>,
        create: Option<u16>,
    ) -> Option<u16> {
        self.admit_at(key, now, seg, host, create, self.find(key, now))
    }

    pub fn admit_inbound(&mut self, target: Inbound, now: u64, seg: Segment) -> Option<u16> {
        let Inbound { key, public, slot } = target;
        let Some(i) = slot else {
            return self.admit(key, now, seg, None, Some(public));
        };
        // Fail closed if the slot has expired or been reused since reverse().
        let entry = self.slots.get(i)?.as_ref()?;
        if entry.expires <= now || entry.public != public || entry.key != key {
            return None;
        }
        self.admit_at(key, now, seg, None, None, Some((i, true)))
    }

    fn admit_at(
        &mut self,
        key: Key,
        now: u64,
        seg: Segment,
        host: Option<Mac>,
        create: Option<u16>,
        mut found: Option<(usize, bool)>,
    ) -> Option<u16> {
        let outbound = host.is_some();
        if let Some((i, true)) = found
            && key.proto == TCP
            && seg.flags & 0x17 == 2
            && matches!(self.slots.get(i)?.as_ref()?.state, State::Closing)
        {
            // A new connection needs its own authorization and accounting.
            // Return-only traffic must not reopen an old outbound pinhole.
            create?;
            self.retire(i, now);
            found = Some((i, false));
        }
        let i = if let Some((i, true)) = found {
            i
        } else {
            let requested = create?;
            if key.proto == TCP && seg.flags & 0x17 != 2 {
                return None;
            }
            // A flow that is not established gives way to a new one: within
            // a share once that is spent (a LAN host's, a remote network's
            // or the WAN's as a whole), and from anyone once this key's
            // whole probe window is in use. Floods of unanswered openers
            // then displace each other, not working connections, and no
            // single host or remote network can fill the table.
            let (owner, shares) = match host {
                Some(mac) => {
                    let owner = self.host(mac);
                    (owner, [Some(Scope::Host(owner)), None])
                }
                None => {
                    let owner = self.source(key.remote);
                    (owner, [Some(Scope::Source(owner)), Some(Scope::Inbound)])
                }
            };
            let mut slot = found.map(|(i, _)| i);
            for scope in shares.into_iter().flatten() {
                // One flow given up can settle both of the WAN's shares.
                if self.spent(scope) {
                    let displaced = self.displace(key, now, scope)?;
                    self.retire(displaced, now);
                    slot.get_or_insert(displaced);
                }
            }
            let i = match slot {
                Some(i) => i,
                None => self.displace(key, now, Scope::Any)?,
            };
            self.retire(i, now);
            let public = if M != 0 && requested == 0 {
                self.bind(key)?
            } else {
                requested
            };
            let counts = if outbound {
                &mut self.hosts
            } else {
                self.inbound = self.inbound.saturating_add(1);
                &mut self.sources
            };
            let count = counts.get_mut(usize::from(owner))?;
            *count = count.saturating_add(1);
            *self.slots.get_mut(i)? = Some(Entry {
                key,
                public,
                state: State::Syn {
                    from_lan: outbound,
                    answered: false,
                },
                expires: 0,
                from_wan: !outbound,
                awaiting_lan: !outbound,
                replied: false,
                lan_fin: false,
                wan_fin: false,
                lan_ack: None,
                lan_isn: 0,
                owner,
            });
            self.admissions = self.admissions.saturating_add(1);
            i
        };
        let entry = self.slots.get_mut(i)?.as_mut()?;
        if create.is_some_and(|port| port != 0 && port != entry.public) {
            return None;
        }
        entry.touch(now, seg, outbound);
        Some(entry.public)
    }

    /// Sharing one external port does not give arbitrary WAN hosts a pinhole.
    pub fn reverse(&self, mut key: Key, now: u64, rules: &[Option<Rule>]) -> Option<Inbound> {
        let public = key.port;
        let slot = if let Some(port) = public.checked_sub(FIRST_DYNAMIC) {
            let mapping = self.mappings.get(usize::from(port))?.as_ref()?;
            if mapping.peers == 0 || mapping.proto != key.proto {
                return None;
            }
            key.lan = mapping.ip.into();
            key.port = mapping.port;
            let (i, true) = self.find(key, now)? else {
                return None;
            };
            if self.slots.get(i)?.as_ref()?.public != public {
                return None;
            }
            Some(i)
        } else {
            let rule = rules
                .iter()
                .flatten()
                .find(|r| r.lan.is_ipv4() && r.proto == key.proto && r.public == public)?;
            key.lan = rule.lan;
            key.port = rule.port;
            None
        };
        Some(Inbound { key, public, slot })
    }
}

#[cfg(test)]
impl<const N: usize, const M: usize> Table<N, M> {
    /// Recount everything the counters claim. A flow counts from creation
    /// until it is retired, which is when `expires` returns to zero.
    pub(crate) fn audit(&self) {
        let (mut inbound, mut peers) = (0usize, [0usize; M]);
        let (mut hosts, mut sources) = ([0usize; 256], [0usize; 256]);
        for e in self.slots.iter().flatten().filter(|e| e.expires != 0) {
            let dynamic = e.public.checked_sub(FIRST_DYNAMIC).map(usize::from);
            if let Some(n) = dynamic.and_then(|i| peers.get_mut(i)) {
                *n = n.saturating_add(1);
            }
            let counts = if e.from_wan {
                assert_eq!(e.owner, self.source(e.key.remote), "source bucket");
                inbound = inbound.saturating_add(1);
                &mut sources
            } else {
                &mut hosts
            };
            if let Some(n) = counts.get_mut(usize::from(e.owner)) {
                *n = n.saturating_add(1);
            }
        }
        assert_eq!(self.inbound, inbound, "inbound flows");
        assert!(inbound <= Self::inbound_share());
        for (name, held, counted, share) in [
            ("host", &self.hosts, hosts, Self::host_share()),
            ("source", &self.sources, sources, Self::source_share()),
        ] {
            for (bucket, (held, counted)) in held.iter().zip(counted).enumerate() {
                assert_eq!(usize::from(*held), counted, "{name} bucket {bucket}");
                assert!(counted <= share, "{name} bucket {bucket} over its share");
            }
        }
        for (port, (mapping, counted)) in self.mappings.iter().zip(peers).enumerate() {
            let held = mapping.map_or(0, |m| usize::from(m.peers));
            assert_eq!(held, counted, "mapping {port}");
        }
    }
}
