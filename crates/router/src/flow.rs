use core::net::{IpAddr, Ipv4Addr};

use crate::packet::{ICMP, ICMP6, Ip, Segment, TCP, UDP};

pub const FIRST_DYNAMIC: u16 = 49152;
pub const MAX_FLOWS: usize = 16384;
pub const MAX_RULES: usize = 32;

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

    fn hash(self) -> usize {
        let mut h =
            u64::from(self.proto) << 32 | u64::from(self.port) << 16 | u64::from(self.service);
        for addr in [self.lan, self.remote] {
            let n = match addr {
                IpAddr::V4(a) => u128::from(a.to_bits()),
                IpAddr::V6(a) => a.to_bits(),
            };
            for word in [(n >> 64) as u64, n as u64] {
                h = (h ^ word).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                h ^= h >> 29;
            }
        }
        h as usize
    }
}

#[derive(Clone, Copy)]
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
}

impl Entry {
    fn touch(&mut self, now: u64, flags: u8, outbound: bool) {
        if self.awaiting_lan && !outbound {
            // Repeated inbound SYNs/datagrams cannot keep an unanswered forward alive.
            if self.expires == 0 {
                self.expires = now.saturating_add(10_000);
            }
            return;
        }
        self.awaiting_lan = false;
        let ttl = match self.key.proto {
            TCP => {
                if flags & 5 != 0 {
                    self.state = State::Closing;
                } else if let State::Syn { from_lan, answered } = &mut self.state {
                    if outbound != *from_lan && flags & 0x12 == 0x12 {
                        *answered = true;
                    } else if outbound == *from_lan && *answered && flags & 0x12 == 0x10 {
                        self.state = State::Open;
                    }
                }
                match self.state {
                    State::Syn { .. } => 60_000,
                    State::Open => 3_600_000,
                    State::Closing => 30_000,
                }
            }
            UDP => 120_000,
            _ => 30_000,
        };
        self.expires = now.saturating_add(ttl);
    }
}

#[derive(Clone, Copy)]
struct Mapping {
    ip: Ipv4Addr,
    port: u16,
    proto: u8,
    peers: u16,
}

/// The firewall uses only the peer table (M=0). NAT adds a separate
/// endpoint-independent address/port map, indexed in reverse by public port.
pub struct Table<const N: usize, const M: usize = 0> {
    slots: [Option<Entry>; N],
    mappings: [Option<Mapping>; M],
    inbound: usize,
    cursor: usize,
}

impl<const N: usize, const M: usize> Table<N, M> {
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            mappings: [None; M],
            inbound: 0,
            cursor: 0,
        }
    }

    pub fn clear(&mut self) {
        self.slots.fill(None);
        self.mappings.fill(None);
        self.inbound = 0;
    }

    pub fn active(&self, now: u64) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|e| e.expires > now)
            .count()
    }

    pub fn remove_rule(&mut self, rule: Rule) {
        for i in 0..N {
            if self.slots.get(i).is_some_and(|slot| {
                slot.is_some_and(|e| {
                    e.key.lan == rule.lan && e.key.port == rule.port && e.key.proto == rule.proto
                })
            }) {
                self.retire(i);
            }
        }
    }

    fn retire(&mut self, i: usize) {
        let Some(Some(entry)) = self.slots.get_mut(i) else {
            return;
        };
        if entry.expires == 0 {
            return;
        }
        entry.expires = 0;
        if entry.from_wan {
            self.inbound = self.inbound.saturating_sub(1);
        }
        if let Some(port) = entry.public.checked_sub(FIRST_DYNAMIC)
            && let Some(Some(mapping)) = self.mappings.get_mut(usize::from(port))
        {
            mapping.peers = mapping.peers.saturating_sub(1);
        }
    }

    // Lookups enforce expiry immediately. Amortize releasing idle mappings
    // and reclaiming the inbound quota across timer ticks, not packet arrivals.
    pub fn sweep(&mut self, now: u64) {
        for _ in 0..N.min(512) {
            let i = self.cursor;
            if self
                .slots
                .get(i)
                .is_some_and(|e| e.is_some_and(|e| e.expires != 0 && e.expires <= now))
            {
                self.retire(i);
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
        .hash();
        let mut free = None;
        for delta in 0..M.min(64) {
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
        let start = key.hash();
        for delta in 0..N.min(64) {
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

    pub fn contains(&self, key: Key, now: u64) -> bool {
        matches!(self.find(key, now), Some((_, true)))
    }

    pub fn public(&self, key: Key, now: u64) -> Option<u16> {
        let (i, true) = self.find(key, now)? else {
            return None;
        };
        Some(self.slots.get(i)?.as_ref()?.public)
    }

    /// `create` is None for return-only traffic, zero for a dynamic port, or
    /// a reserved port for a static forward. The dynamic port is a reverse index.
    pub fn admit(
        &mut self,
        key: Key,
        now: u64,
        flags: u8,
        outbound: bool,
        create: Option<u16>,
    ) -> Option<u16> {
        let (i, live) = self.find(key, now)?;
        if !live {
            let requested = create?;
            if key.proto == TCP && flags & 0x17 != 2 {
                return None;
            }
            self.retire(i);
            if !outbound && self.inbound >= (N / 4).max(1) {
                return None;
            }
            let public = if M != 0 && requested == 0 {
                self.bind(key)?
            } else {
                requested
            };
            if !outbound {
                self.inbound = self.inbound.saturating_add(1);
            }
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
            });
        }
        let entry = self.slots.get_mut(i)?.as_mut()?;
        if create.is_some_and(|port| port != 0 && port != entry.public) {
            return None;
        }
        entry.touch(now, flags, outbound);
        Some(entry.public)
    }

    /// Sharing one external port does not give arbitrary WAN hosts a pinhole.
    pub fn reverse(&self, key: Key, now: u64) -> Option<Key> {
        let i = usize::from(key.port.checked_sub(FIRST_DYNAMIC)?);
        let mapping = self.mappings.get(i)?.as_ref()?;
        if mapping.peers == 0 || mapping.proto != key.proto {
            return None;
        }
        let peer = Key {
            lan: mapping.ip.into(),
            port: mapping.port,
            ..key
        };
        (self.public(peer, now)? == key.port).then_some(peer)
    }
}
