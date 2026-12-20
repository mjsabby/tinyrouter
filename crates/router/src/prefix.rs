use core::net::Ipv6Addr;

/// Includes the active /64 and a permanently reserved configured fallback.
pub(crate) const MAX_LAN_PREFIXES: usize = 32;
pub(crate) const MAX_LAN_VALID: u32 = 86_400;
const RETIRE_MILLIS: u64 = MAX_LAN_VALID as u64 * 1000;

#[derive(Clone, Copy)]
struct Entry {
    prefix: u64,
    until: u64,
}

impl Entry {
    const EMPTY: Self = Self {
        prefix: 0,
        until: 0,
    };
}

/// Each active prefix already owns the slot needed to retire it. Keeping a
/// separate reservation for the static fallback also makes lease expiry safe
/// when unexpired history fills the table.
#[derive(Clone, Copy)]
pub(crate) struct PrefixHistory {
    entries: [Entry; MAX_LAN_PREFIXES],
    len: usize,
    active: Option<u64>,
    fallback: Option<u64>,
}

fn network(a: Ipv6Addr) -> u64 {
    (a.to_bits() >> 64) as u64
}

impl PrefixHistory {
    pub const fn new() -> Self {
        Self {
            entries: [Entry::EMPTY; MAX_LAN_PREFIXES],
            len: 0,
            active: None,
            fallback: None,
        }
    }

    pub fn reserve(&mut self, fallback: Option<Ipv6Addr>) {
        *self = Self::new();
        self.fallback = fallback.map(network);
        if let Some(prefix) = self.fallback {
            self.entries[0] = Entry { prefix, until: 0 };
            self.len = 1;
        }
    }

    fn slot(&self, prefix: u64, now: u64) -> Option<usize> {
        self.entries
            .iter()
            .take(self.len)
            .position(|e| e.prefix == prefix)
            .or_else(|| {
                self.entries.iter().take(self.len).position(|e| {
                    Some(e.prefix) != self.active
                        && Some(e.prefix) != self.fallback
                        && e.until <= now
                })
            })
            .or_else(|| (self.len < MAX_LAN_PREFIXES).then_some(self.len))
    }

    pub fn can_assign(&self, next: Option<Ipv6Addr>, now: u64) -> bool {
        next.is_none_or(|a| self.slot(network(a), now).is_some())
    }

    pub fn assign(&mut self, next: Option<Ipv6Addr>, now: u64) -> Option<()> {
        let next = next.map(network);
        if next == self.active {
            return Some(());
        }
        let slot = match next {
            Some(prefix) => Some(self.slot(prefix, now)?),
            None => None,
        };
        for e in self.entries.iter_mut().take(self.len) {
            if Some(e.prefix) == self.active {
                e.until = now.saturating_add(RETIRE_MILLIS);
            }
        }
        if let (Some(prefix), Some(i)) = (next, slot) {
            *self.entries.get_mut(i)? = Entry {
                prefix,
                until: u64::MAX,
            };
            self.len = self.len.max(i.saturating_add(1));
        }
        self.active = next;
        Some(())
    }

    pub fn contains(&self, addr: Ipv6Addr, now: u64) -> bool {
        let prefix = network(addr);
        self.entries.iter().take(self.len).any(|e| {
            e.prefix == prefix
                && (Some(prefix) == self.active || Some(prefix) == self.fallback || e.until > now)
        })
    }

    pub fn retired(&self, now: u64) -> impl Iterator<Item = Ipv6Addr> + '_ {
        self.entries
            .iter()
            .take(self.len)
            .filter(move |e| Some(e.prefix) != self.active && e.until > now)
            .map(|e| Ipv6Addr::from_bits(u128::from(e.prefix) << 64))
    }

    pub fn expire(&mut self, now: u64) {
        let mut kept = 0usize;
        for i in 0..self.len {
            let Some(e) = self.entries.get(i).copied() else {
                break;
            };
            if (Some(e.prefix) == self.active || Some(e.prefix) == self.fallback || e.until > now)
                && let Some(slot) = self.entries.get_mut(kept)
            {
                *slot = e;
                kept = kept.saturating_add(1);
            }
        }
        self.len = kept;
    }
}
