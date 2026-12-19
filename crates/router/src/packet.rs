use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub type Mac = [u8; 6];
pub const FRAME_SIZE: usize = 2048;
pub const BROADCAST: Mac = [0xff; 6];
pub const ARP: u16 = 0x0806;
pub const V4: u16 = 0x0800;
pub const V6: u16 = 0x86dd;
pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP6: u8 = 58;

#[derive(Clone)]
pub struct PacketBuf {
    buf: [u8; FRAME_SIZE],
    len: usize,
}

impl PacketBuf {
    pub const EMPTY: Self = Self {
        buf: [0; FRAME_SIZE],
        len: 0,
    };

    pub fn zeroed(len: usize) -> Option<Self> {
        (len <= FRAME_SIZE).then_some(Self { len, ..Self::EMPTY })
    }

    pub fn from_bytes(data: &[u8]) -> Option<Self> {
        let mut packet = Self::EMPTY;
        packet.copy_from(data)?;
        Some(packet)
    }

    pub fn copy_from(&mut self, data: &[u8]) -> Option<()> {
        put(&mut self.buf, 0, data)?;
        self.len = data.len();
        Some(())
    }

    pub fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        self.buf.get_mut(..self.len).unwrap_or_default()
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }
}

pub fn read<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.first_chunk().copied()
}

pub fn word(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(read(b, at)?))
}

pub fn long(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(read(b, at)?))
}

pub fn put(b: &mut [u8], at: usize, data: &[u8]) -> Option<()> {
    b.get_mut(at..)?
        .get_mut(..data.len())?
        .copy_from_slice(data);
    Some(())
}

pub fn set16(b: &mut [u8], at: usize, n: u16) -> Option<()> {
    put(b, at, &n.to_be_bytes())
}

pub fn set32(b: &mut [u8], at: usize, n: u32) -> Option<()> {
    put(b, at, &n.to_be_bytes())
}

pub fn ip4(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    Some(Ipv4Addr::from_octets(read(b, at)?))
}

pub fn ip6(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    Some(Ipv6Addr::from_octets(read(b, at)?))
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum >> 16).wrapping_add(sum & 0xffff);
    }
    !(sum as u16)
}

fn sum(data: &[u8]) -> u32 {
    let (words, tail) = data.as_chunks::<2>();
    let last = u32::from(tail.first().copied().unwrap_or(0)) << 8;
    words.iter().fold(last, |s, &w| {
        s.wrapping_add(u32::from(u16::from_be_bytes(w)))
    })
}

pub fn checksum(data: &[u8]) -> u16 {
    fold(sum(data))
}

/// RFC 1624, equation 3. All inputs are in host byte order.
pub fn replace(check: u16, before: u16, after: u16) -> u16 {
    fold(
        u32::from(!check)
            .wrapping_add(u32::from(!before))
            .wrapping_add(u32::from(after)),
    )
}

/// True for an ICMP message whose every byte outside the checksum is zero.
pub fn zero_except_checksum(icmp: &[u8]) -> bool {
    icmp.iter()
        .enumerate()
        .all(|(i, b)| *b == 0 || matches!(i, 2 | 3))
}

pub fn transport(src: IpAddr, dst: IpAddr, proto: u8, data: &[u8]) -> Option<u16> {
    let (a, b) = match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) if proto != ICMP => (sum(&s.octets()), sum(&d.octets())),
        (IpAddr::V6(s), IpAddr::V6(d)) => (sum(&s.octets()), sum(&d.octets())),
        (IpAddr::V4(_), IpAddr::V4(_)) => return Some(checksum(data)),
        _ => return None,
    };
    Some(fold(
        a.wrapping_add(b)
            .wrapping_add(u32::from(proto))
            .wrapping_add(u32::try_from(data.len()).ok()?)
            .wrapping_add(sum(data)),
    ))
}

pub fn unicast_mac(m: Mac) -> bool {
    m != [0; 6] && m[0] & 1 == 0
}

pub fn unicast4(a: Ipv4Addr) -> bool {
    !a.is_loopback() && a.octets()[0] != 0 && a.octets()[0] < 224
}

pub fn routable6(a: Ipv6Addr) -> bool {
    !a.is_multicast()
        && !a.is_unspecified()
        && !a.is_loopback()
        && !a.is_unicast_link_local()
        && a.to_ipv4_mapped().is_none()
}

pub fn prefix4(a: Ipv4Addr, b: Ipv4Addr, len: u8) -> bool {
    (a.to_bits() ^ b.to_bits()).leading_zeros() >= u32::from(len)
}

pub fn prefix6(a: Ipv6Addr, b: Ipv6Addr, len: u8) -> bool {
    (a.to_bits() ^ b.to_bits()).leading_zeros() >= u32::from(len)
}

#[derive(Clone, Copy)]
pub struct Ip {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub hops: u8,
    pub len: usize,
    pub header: usize,
}

impl Ip {
    fn header4(b: &[u8]) -> Option<Self> {
        let h = b.first_chunk::<20>()?;
        // Do not forward IP options or fragments around the stateful filter.
        if h[0] != 0x45 || word(h, 6)? & !0x4000 != 0 || checksum(h) != 0 {
            return None;
        }
        Some(Self {
            src: ip4(h, 12)?.into(),
            dst: ip4(h, 16)?.into(),
            proto: h[9],
            hops: h[8],
            len: usize::from(word(h, 2)?),
            header: 20,
        })
    }

    pub fn quoted4(b: &[u8]) -> Option<(Self, Segment)> {
        let ip = Self::header4(b)?;
        let data = b.get(20..ip.len.min(b.len()))?;
        if !matches!(ip.proto, TCP | UDP | ICMP)
            || (ip.proto == TCP && ip.len < 40)
            || (ip.proto == UDP && usize::from(word(data, 4)?) != ip.len.checked_sub(20)?)
        {
            return None;
        }
        Some((ip, Segment::parse(ip.proto, data, true)?))
    }

    pub fn parse(ether: u16, b: &[u8]) -> Option<Self> {
        let ip = match ether {
            V4 => Self::header4(b)?,
            V6 => {
                let h = b.first_chunk::<40>()?;
                if h[0] >> 4 != 6 {
                    return None;
                }
                Self {
                    src: ip6(h, 8)?.into(),
                    dst: ip6(h, 24)?.into(),
                    proto: h[6],
                    hops: h[7],
                    len: 40usize.checked_add(usize::from(word(h, 4)?))?,
                    header: 40,
                }
            }
            _ => return None,
        };
        b.get(ip.header..ip.len)?;
        Some(ip)
    }

    pub fn segment(&self, b: &[u8]) -> Option<Segment> {
        let data = b.get(self.header..self.len)?;
        let seg = Segment::parse(self.proto, data, false)?;
        let omitted = self.proto == UDP && word(data, 6)? == 0;
        if (omitted && self.src.is_ipv6())
            || (!omitted && transport(self.src, self.dst, self.proto, data)? != 0)
        {
            return None;
        }
        Some(seg)
    }
}

#[derive(Clone, Copy, Default)]
pub struct Segment {
    pub src: u16,
    pub dst: u16,
    /// TCP flags or ICMP type.
    pub flags: u8,
    /// TCP sequence number, acknowledgment number and payload length of a
    /// fully parsed segment. Zero for everything else, including quotes.
    pub seq: u32,
    pub ack: u32,
    pub len: u16,
}

impl Segment {
    pub fn parse(proto: u8, b: &[u8], quoted: bool) -> Option<Self> {
        let h = b.first_chunk::<8>()?;
        let mut seg = Self::default();
        match proto {
            TCP if quoted => {}
            TCP => {
                let t = b.first_chunk::<20>()?;
                let size = usize::from(t[12] >> 4) << 2;
                if !(20..=b.len()).contains(&size) || t[13] & 2 != 0 && t[13] & 5 != 0 {
                    return None;
                }
                seg.flags = t[13];
                seg.seq = long(t, 4)?;
                seg.ack = long(t, 8)?;
                seg.len = u16::try_from(b.len().checked_sub(size)?).ok()?;
            }
            UDP if quoted || usize::from(word(h, 4)?) == b.len() => {}
            ICMP | ICMP6 => {
                if h[1] != 0 && matches!((proto, h[0]), (ICMP, 0 | 8) | (ICMP6, 128 | 129)) {
                    return None;
                }
                seg.src = word(h, 4)?;
                seg.flags = h[0];
                return Some(seg);
            }
            _ => return None,
        }
        (seg.src, seg.dst) = (word(h, 0)?, word(h, 2)?);
        (seg.dst != 0 && seg.src != 0).then_some(seg)
    }
}

pub fn ethernet(pkt: &mut PacketBuf, src: Mac, dst: Mac, ether: u16) -> Option<()> {
    let b = pkt.bytes_mut();
    put(b, 0, &dst)?;
    put(b, 6, &src)?;
    set16(b, 12, ether)
}

/// Build an IP frame with space for Ethernet. ICMP and UDP checksums are filled here.
pub fn frame(src: IpAddr, dst: IpAddr, proto: u8, hops: u8, payload: &[u8]) -> Option<PacketBuf> {
    let header: usize = if src.is_ipv4() { 20 } else { 40 };
    let len = header.checked_add(payload.len())?;
    let mut pkt = PacketBuf::zeroed(len.checked_add(14)?)?;
    let b = pkt.bytes_mut().get_mut(14..)?;
    let (h, data) = b.split_at_mut_checked(header)?;
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            put(h, 0, &[0x45])?;
            set16(h, 2, u16::try_from(len).ok()?)?;
            set16(h, 6, 0x4000)?;
            put(h, 8, &[hops, proto])?;
            put(h, 12, &s.octets())?;
            put(h, 16, &d.octets())?;
            let c = checksum(h);
            set16(h, 10, c)?;
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            put(h, 0, &[0x60])?;
            set16(h, 4, u16::try_from(payload.len()).ok()?)?;
            put(h, 6, &[proto, hops])?;
            put(h, 8, &s.octets())?;
            put(h, 24, &d.octets())?;
        }
        _ => return None,
    }
    data.copy_from_slice(payload);
    let pos = match proto {
        UDP => 6,
        ICMP | ICMP6 => 2,
        TCP => 16,
        _ => return None,
    };
    set16(data, pos, 0)?;
    let c = transport(src, dst, proto, data)?;
    set16(data, pos, if c == 0 && proto == UDP { 0xffff } else { c })?;
    set16(pkt.bytes_mut(), 12, if src.is_ipv4() { V4 } else { V6 })?;
    Some(pkt)
}

pub fn udp(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, data: &[u8]) -> Option<PacketBuf> {
    let mut b = [0; FRAME_SIZE];
    let b = b.get_mut(..8usize.checked_add(data.len())?)?;
    set16(b, 0, sport)?;
    set16(b, 2, dport)?;
    set16(b, 4, u16::try_from(b.len()).ok()?)?;
    put(b, 8, data)?;
    let hops = if matches!(dst, IpAddr::V6(a) if a.is_multicast()) {
        1
    } else {
        64
    };
    frame(src, dst, UDP, hops, b)
}

pub fn decrement(ip: Ip, b: &mut [u8]) -> Option<()> {
    let ttl = ip.hops.checked_sub(1)?;
    if ip.src.is_ipv4() {
        let old = word(b, 8)?;
        let c = replace(word(b, 10)?, old, u16::from_be_bytes([ttl, ip.proto]));
        set16(b, 10, c)?;
        put(b, 8, &[ttl])
    } else {
        put(b, 7, &[ttl])
    }
}

pub fn translate(b: &mut [u8], proto: u8, outgoing: bool, addr: Ipv4Addr, port: u16) -> Option<()> {
    let (h, data) = b.split_at_mut_checked(20)?;
    let ip_at = if outgoing { 12 } else { 16 };
    let port_at = if proto == ICMP {
        4
    } else if outgoing {
        0
    } else {
        2
    };
    let check_at = match proto {
        TCP => 16,
        UDP => 6,
        ICMP => 2,
        _ => return None,
    };
    let mut header = word(h, 10)?;
    // A minimum-length ICMP error quotes just eight bytes of TCP, before
    // the checksum field. Normal TCP frames have already passed full parsing.
    let short = proto == TCP && data.len() < 18;
    let mut check = if short { 0 } else { word(data, check_at)? };
    let omitted = short || (proto == UDP && check == 0);
    let mut at = ip_at;
    for pair in addr.octets().as_chunks::<2>().0 {
        let (old, new) = (word(h, at)?, u16::from_be_bytes(*pair));
        header = replace(header, old, new);
        if proto != ICMP {
            check = replace(check, old, new);
        }
        at = at.checked_add(2)?;
    }
    put(h, ip_at, &addr.octets())?;
    set16(h, 10, header)?;
    check = replace(check, word(data, port_at)?, port);
    set16(data, port_at, port)?;
    // ICMPv4 has no pseudo-header, so the message can be all zero (an echo
    // reply with identifier and sequence zero and no payload). The sum of
    // nothing is +0, which RFC 1624 arithmetic cannot produce: its checksum
    // is 0xffff, not the 0x0000 an incremental update arrives at.
    if proto == ICMP && check == 0 && zero_except_checksum(data) {
        check = 0xffff;
    }
    if !omitted {
        set16(
            data,
            check_at,
            if proto == UDP && check == 0 {
                0xffff
            } else {
                check
            },
        )?;
    }
    Some(())
}
