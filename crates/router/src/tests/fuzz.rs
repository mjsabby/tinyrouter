//! Structure-aware fuzzing with invariants. Frames are generated from the
//! protocols the router speaks, mutated, usually given valid checksums again,
//! and fed to the ports while simulated time, link state and transmit queues
//! change. Every transmitted frame is checked, and three properties of the
//! filter are asserted throughout:
//!
//! * input on the WAN alone never creates flow state, touches management or
//!   causes anything but the router's own RA/DAD traffic on a LAN;
//! * every packet delivered to a LAN host matches a 5-tuple that a LAN host
//!   itself sent first (no forwards are configured in that run);
//! * nothing leaves the WAN untranslated, malformed or with a bad checksum.
//!
//! `FUZZ_ITERS` and `FUZZ_SEEDS` scale a run, e.g.
//! `FUZZ_ITERS=4000000 FUZZ_SEEDS=6 cargo test --release -p router fuzz`.
use super::hardening::is_udp;
use super::*;
use std::boxed::Box;
use std::collections::HashSet;
use std::println;

struct FNic {
    mac: Mac,
    up: bool,
    full: bool,
    rx: VecDeque<PacketBuf>,
    tx: Vec<PacketBuf>,
}

impl NicDriver for FNic {
    fn mac_addr(&self) -> Mac {
        self.mac
    }
    fn mtu(&self) -> u16 {
        1500
    }
    fn link_up(&self) -> bool {
        self.up
    }
    fn reclaim_tx(&mut self) {}
    fn try_rx(&mut self) -> Option<PacketBuf> {
        self.rx.pop_front()
    }
    fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        if self.full {
            return Err(pkt);
        }
        self.tx.push(pkt);
        Ok(())
    }
}

struct Rng(u64);

impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.u64() % n as u64) as usize
    }
    fn chance(&mut self, num: u64, den: u64) -> bool {
        self.u64() % den < num
    }
    fn pick<T: Copy>(&mut self, s: &[T]) -> T {
        s[self.below(s.len())]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.u64() as u8).collect()
    }
    fn blob(&mut self, max: usize, min: usize) -> Vec<u8> {
        let n = self.below(max) + min;
        self.bytes(n)
    }
}

const PSK: [u8; 32] = [42; 32];
const LAN2: Mac = [2, 0, 0, 0, 0, 7];

fn v4(rng: &mut Rng) -> Ipv4Addr {
    if rng.chance(1, 12) {
        return Ipv4Addr::from_bits(rng.u64() as u32);
    }
    rng.pick(&[
        W4,
        W4,
        L4,
        H4,
        H4,
        G4,
        R4,
        R4,
        Ipv4Addr::new(192, 168, 100, 81),
        Ipv4Addr::new(192, 168, 100, 255),
        Ipv4Addr::new(192, 168, 100, 0),
        Ipv4Addr::new(192, 168, 101, 1),
        Ipv4Addr::new(192, 168, 101, 9),
        Ipv4Addr::BROADCAST,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::LOCALHOST,
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(169, 254, 1, 1),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(192, 0, 2, 77),
        Ipv4Addr::new(192, 0, 2, 255),
        Ipv4Addr::new(203, 0, 113, 9),
    ])
}

fn v6(rng: &mut Rng) -> Ipv6Addr {
    if rng.chance(1, 12) {
        return Ipv6Addr::from_bits(u128::from(rng.u64()) << 64 | u128::from(rng.u64()));
    }
    rng.pick(&[
        W6,
        W6,
        L6,
        H6,
        H6,
        R6,
        R6,
        link_local(GATE),
        link_local(HOST),
        link_local(WAN),
        link_local(LAN),
        link_local(LAN2),
        NODES,
        ROUTERS,
        solicited(L6),
        solicited(W6),
        solicited(link_local(LAN)),
        solicited(link_local(WAN)),
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0202),
        Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x81),
        Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 5),
        Ipv6Addr::new(0x2001, 0xdb8, 2, 9, 0, 0, 0, 5),
        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 9),
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2),
    ])
}

/// Mostly plausible source/destination pairs for the ingress port.
fn ends4(rng: &mut Rng, from: usize) -> (IpAddr, IpAddr) {
    if rng.chance(1, 3) {
        return (v4(rng).into(), v4(rng).into());
    }
    let host2 = Ipv4Addr::new(192, 168, 101, 9);
    let other = Ipv4Addr::new(192, 168, 100, 81);
    let (s, d) = match from {
        0 => (
            rng.pick(&[R4, R4, R4, G4, Ipv4Addr::new(203, 0, 113, 9)]),
            rng.pick(&[W4, W4, W4, W4, H4, L4]),
        ),
        1 => (
            rng.pick(&[H4, H4, H4, other]),
            rng.pick(&[R4, R4, R4, G4, Ipv4Addr::new(203, 0, 113, 9), L4, W4, host2]),
        ),
        _ => (
            host2,
            rng.pick(&[R4, R4, H4, Ipv4Addr::new(192, 168, 101, 1)]),
        ),
    };
    (s.into(), d.into())
}

fn ends6(rng: &mut Rng, from: usize) -> (IpAddr, IpAddr) {
    if rng.chance(1, 3) {
        return (v6(rng).into(), v6(rng).into());
    }
    let host2 = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 5);
    let other = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x81);
    let far = Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 9);
    let (s, d) = match from {
        0 => (
            rng.pick(&[R6, R6, R6, far, link_local(GATE)]),
            rng.pick(&[H6, H6, H6, other, host2, W6, W6, L6, link_local(WAN)]),
        ),
        1 => (
            rng.pick(&[H6, H6, H6, other, link_local(HOST)]),
            rng.pick(&[R6, R6, R6, far, L6, link_local(LAN), W6, host2]),
        ),
        _ => (
            host2,
            rng.pick(&[R6, R6, H6, Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1)]),
        ),
    };
    (s.into(), d.into())
}

fn port(rng: &mut Rng) -> u16 {
    match rng.below(10) {
        0 => rng.u64() as u16,
        1..=3 => 49152 + rng.below(72) as u16,
        _ => rng.pick(&[
            0, 53, 67, 68, 80, 443, 546, 547, 1000, 1001, 4444, 8443, 51800,
        ]),
    }
}

fn tcp_bytes(rng: &mut Rng, sport: u16, dport: u16) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    set16(&mut t, 0, sport).unwrap();
    set16(&mut t, 2, dport).unwrap();
    t[12] = rng.pick(&[0x50, 0x50, 0x50, 0x60, 0x40, 0xf0]);
    t[13] = rng.pick(&[
        2, 2, 0x12, 0x12, 0x10, 0x10, 0x18, 0x11, 4, 0x14, 1, 0, 3, 6, 0x29, 0xc2,
    ]);
    let extra = rng.below(40);
    t.extend(rng.bytes(extra));
    t
}

fn udp_bytes(rng: &mut Rng, sport: u16, dport: u16, body: &[u8]) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    set16(&mut u, 0, sport).unwrap();
    set16(&mut u, 2, dport).unwrap();
    let len = if rng.chance(1, 20) {
        rng.u64() as u16
    } else {
        (8 + body.len()) as u16
    };
    set16(&mut u, 4, len).unwrap();
    u.extend_from_slice(body);
    u
}

fn raw_ip(src: IpAddr, dst: IpAddr, proto: u8, hops: u8, payload: &[u8]) -> Vec<u8> {
    // Built by hand so that unusual protocols and families are reachable too.
    let mut f = vec![0u8; 14];
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            set16(&mut f, 12, V4).unwrap();
            let mut h = vec![0x45, 0, 0, 0, 0, 0, 0x40, 0, hops, proto, 0, 0];
            set16(&mut h, 2, (20 + payload.len()) as u16).unwrap();
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&d.octets());
            f.extend(h);
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            set16(&mut f, 12, V6).unwrap();
            let mut h = vec![0x60, 0, 0, 0, 0, 0, proto, hops];
            set16(&mut h, 4, payload.len() as u16).unwrap();
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&d.octets());
            f.extend(h);
        }
        _ => {}
    }
    f.extend_from_slice(payload);
    f
}

/// Recompute IPv4 header and transport checksums where the frame still parses.
fn fix(f: &mut [u8]) {
    let Some(ether) = word(f, 12) else { return };
    let Some(b) = f.get_mut(14..) else { return };
    let (src, dst, proto, header, len): (IpAddr, IpAddr, u8, usize, usize) = match ether {
        V4 => {
            if b.len() < 20 {
                return;
            }
            set16(b, 10, 0).unwrap();
            let c = checksum(&b[..20]);
            set16(b, 10, c).unwrap();
            (
                ip4(b, 12).unwrap().into(),
                ip4(b, 16).unwrap().into(),
                b[9],
                20,
                usize::from(word(b, 2).unwrap()),
            )
        }
        V6 => {
            if b.len() < 40 {
                return;
            }
            (
                ip6(b, 8).unwrap().into(),
                ip6(b, 24).unwrap().into(),
                b[6],
                40,
                40 + usize::from(word(b, 4).unwrap()),
            )
        }
        _ => return,
    };
    let Some(data) = b.get_mut(header..len) else {
        return;
    };
    let pos = match proto {
        TCP => 16,
        UDP => 6,
        ICMP | ICMP6 => 2,
        _ => return,
    };
    if set16(data, pos, 0).is_none() {
        return;
    }
    let c = if proto == ICMP {
        checksum(data)
    } else {
        let (a, b2) = match (src, dst) {
            (IpAddr::V4(s), IpAddr::V4(d)) => (s.octets().to_vec(), d.octets().to_vec()),
            (IpAddr::V6(s), IpAddr::V6(d)) => (s.octets().to_vec(), d.octets().to_vec()),
            _ => return,
        };
        let mut pseudo = a;
        pseudo.extend(b2);
        pseudo.extend_from_slice(&(data.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, proto]);
        pseudo.extend_from_slice(data);
        checksum(&pseudo)
    };
    set16(data, pos, if c == 0 && proto == UDP { 0xffff } else { c }).unwrap();
}

#[derive(Default)]
struct Seen {
    recent: [Vec<Vec<u8>>; 3],
    xid4: u32,
    xid6: [u8; 3],
    server6: Vec<u8>,
    issued: u64,
    salt: [u8; 16],
}

fn nd(rng: &mut Rng, mac: Mac) -> Vec<u8> {
    let kind = rng.pick(&[133u8, 134, 135, 135, 136, 136, 137]);
    let mut b = match kind {
        133 => vec![133, 0, 0, 0, 0, 0, 0, 0],
        134 => {
            let mut b = vec![
                134,
                0,
                0,
                0,
                64,
                rng.pick(&[0, 0x80, 0x40]),
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            set16(&mut b, 6, rng.pick(&[0, 0, 5, 1800, 9000])).unwrap();
            for _ in 0..rng.below(3) {
                b.extend_from_slice(&[
                    3,
                    4,
                    rng.pick(&[64, 64, 64, 56, 0]),
                    rng.pick(&[0xc0, 0x40, 0]),
                ]);
                let valid = rng.pick(&[0u32, 0, 5, 3600, u32::MAX]);
                b.extend_from_slice(&valid.to_be_bytes());
                b.extend_from_slice(&rng.pick(&[0u32, 5, 3600, u32::MAX]).to_be_bytes());
                b.extend_from_slice(&[0; 4]);
                b.extend_from_slice(&v6(rng).octets());
            }
            b
        }
        _ => {
            let mut b = vec![
                kind,
                0,
                0,
                0,
                rng.pick(&[0, 0x20, 0x40, 0x60, 0xe0]),
                0,
                0,
                0,
            ];
            b.extend_from_slice(&v6(rng).octets());
            b
        }
    };
    if rng.chance(3, 4) {
        b.extend_from_slice(&[rng.pick(&[1, 1, 2, 2, 5]), 1]);
        b.extend_from_slice(&if rng.chance(4, 5) {
            mac
        } else {
            [2, 9, 9, 9, 9, 9]
        });
    }
    if rng.chance(1, 10) {
        b.extend_from_slice(&[rng.u64() as u8, rng.pick(&[0, 1, 2])]);
        b.extend(rng.bytes(6));
    }
    b
}

fn dhcp4_bytes(rng: &mut Rng, seen: &Seen, mac: Mac) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = rng.pick(&[1, 2, 2]);
    b[1] = 1;
    b[2] = 6;
    let xid = if rng.chance(4, 5) {
        seen.xid4
    } else {
        rng.u64() as u32
    };
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[12..16].copy_from_slice(&v4(rng).octets());
    b[16..20].copy_from_slice(&v4(rng).octets());
    b[28..34].copy_from_slice(&rng.pick(&[WAN, mac, mac]));
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[53, 1, rng.pick(&[1, 2, 3, 5, 5, 6, 7, 8])]);
    for _ in 0..rng.below(7) {
        let kind = rng.pick(&[1u8, 3, 50, 51, 54, 54, 58, 59, 0, 61]);
        if kind == 0 {
            b.push(0);
            continue;
        }
        let value: Vec<u8> = match kind {
            1 => rng
                .pick(&[
                    0xffff_ff00u32,
                    0xffff_0000,
                    0xffff_fffc,
                    0xffff_fffe,
                    u32::MAX,
                    0,
                    0xff00_ff00,
                ])
                .to_be_bytes()
                .to_vec(),
            51 | 58 | 59 => rng
                .pick(&[0u32, 3, 4, 10, 16, 3600, u32::MAX])
                .to_be_bytes()
                .to_vec(),
            _ => v4(rng).octets().to_vec(),
        };
        let len = if rng.chance(1, 15) {
            rng.below(6)
        } else {
            value.len()
        };
        b.push(kind);
        b.push(len as u8);
        b.extend_from_slice(&value[..len.min(value.len())]);
    }
    if rng.chance(9, 10) {
        b.push(255);
    }
    b
}

fn dhcp4_good(rng: &mut Rng, seen: &Seen) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[0] = 2;
    b[1] = 1;
    b[2] = 6;
    b[4..8].copy_from_slice(&seen.xid4.to_be_bytes());
    b[16..20].copy_from_slice(&rng.pick(&[W4, W4, Ipv4Addr::new(192, 0, 2, 77)]).octets());
    b[28..34].copy_from_slice(&WAN);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(&[
        53,
        1,
        rng.pick(&[2, 5, 5, 6]),
        54,
        4,
        192,
        0,
        2,
        1,
        1,
        4,
        255,
        255,
        255,
        0,
    ]);
    b.extend_from_slice(&[3, 4, 192, 0, 2, 1, 51, 4]);
    b.extend_from_slice(&rng.pick(&[4u32, 20, 120, 3600]).to_be_bytes());
    b.push(255);
    b
}

fn dhcp6_good(rng: &mut Rng, seen: &Seen) -> Vec<u8> {
    let mut m = vec![rng.pick(&[2u8, 7, 7])];
    m.extend_from_slice(&seen.xid6);
    m.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1]);
    m.extend_from_slice(&WAN);
    m.extend_from_slice(&[0, 2, 0, 10, 0, 3, 0, 1, 9, 9, 9, 9, 9, 0]);
    m.extend_from_slice(&[
        0, 25, 0, 41, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 26, 0, 25,
    ]);
    let life = rng.pick(&[4u32, 20, 120, 3600]).to_be_bytes();
    m.extend_from_slice(&life);
    m.extend_from_slice(&life);
    m.push(rng.pick(&[56, 56, 64]));
    let base = rng.pick(&[
        Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0),
        Ipv6Addr::new(0x2001, 0xdb8, 7, 0, 0, 0, 0, 0),
    ]);
    m.extend_from_slice(&base.octets());
    m
}

fn dhcp6_bytes(rng: &mut Rng, seen: &Seen) -> Vec<u8> {
    let mut m = vec![rng.pick(&[2u8, 2, 7, 7, 1, 3, 10])];
    if rng.chance(5, 6) {
        m.extend_from_slice(&seen.xid6);
    } else {
        m.extend(rng.bytes(3));
    }
    let opt = |m: &mut Vec<u8>, code: u16, v: &[u8]| {
        m.extend_from_slice(&code.to_be_bytes());
        m.extend_from_slice(&(v.len() as u16).to_be_bytes());
        m.extend_from_slice(v);
    };
    let mut duid = vec![0, 3, 0, 1];
    duid.extend_from_slice(&WAN);
    if rng.chance(9, 10) {
        opt(&mut m, 1, &duid);
    }
    let server = if rng.chance(2, 3) && !seen.server6.is_empty() {
        seen.server6.clone()
    } else {
        vec![0, 3, 0, 1, 9, 9, 9, 9, 9, rng.below(3) as u8]
    };
    if rng.chance(9, 10) {
        opt(&mut m, 2, &server);
    }
    let life = |rng: &mut Rng| rng.pick(&[0u32, 0, 3, 4, 10, 3600, u32::MAX]).to_be_bytes();
    let mut ia = vec![0, 0, 0, rng.pick(&[1, 1, 1, 2])];
    ia.extend_from_slice(&life(rng));
    ia.extend_from_slice(&life(rng));
    for _ in 0..rng.below(3) {
        let mut pd = Vec::new();
        pd.extend_from_slice(&life(rng));
        pd.extend_from_slice(&life(rng));
        pd.push(rng.pick(&[64, 64, 56, 60, 48, 0, 65, 128]));
        let a = v6(rng).to_bits();
        let a = if rng.chance(3, 4) {
            a & (u128::MAX << 64)
        } else {
            a
        };
        pd.extend_from_slice(&a.to_be_bytes());
        opt(&mut ia, 26, &pd);
    }
    if rng.chance(1, 6) {
        opt(&mut ia, 13, &[0, rng.pick(&[0, 3, 6, 1])]);
    }
    if rng.chance(5, 6) {
        opt(&mut m, 25, &ia);
    }
    if rng.chance(1, 8) {
        opt(&mut m, 13, &[0, rng.pick(&[0, 3, 6, 2])]);
    }
    if rng.chance(1, 3) {
        let mut na = vec![0, 0, 0, 2];
        na.extend_from_slice(&life(rng));
        na.extend_from_slice(&life(rng));
        let mut addr = v6(rng).octets().to_vec();
        addr.extend_from_slice(&life(rng));
        addr.extend_from_slice(&life(rng));
        opt(&mut na, 5, &addr);
        opt(&mut m, 3, &na);
    }
    m
}

fn mgmt_bytes(rng: &mut Rng, seen: &Seen) -> Vec<u8> {
    match rng.below(10) {
        0 => rng.blob(60, 0),
        1 => {
            let c: [u8; 16] = rng.bytes(16).try_into().unwrap();
            mgmt::hello(&PSK, &c).to_vec()
        }
        2..=3 => {
            // The claim a CLI would send, usually for the present counter.
            let c: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let issued = match rng.below(8) {
                0 => seen.issued.wrapping_sub(1),
                1 => rng.u64(),
                _ => seen.issued,
            };
            let key = crypto::subkey(&PSK, &seen.salt);
            let quote = mgmt::quote(&key, issued, &seen.salt, &c);
            mgmt::claim(&PSK, &c, &quote).unwrap().to_vec()
        }
        _ => {
            let cmds = [
                "PING",
                "STATS",
                "SHOW_TABLES",
                "SHOW_TABLES arp 0",
                "SHOW_TABLES ndp 5",
                "SHOW_TABLES routes",
                "SHOW_TABLES rules 99999999999999999999999",
                "SHOW_TABLES flows",
                "ADD_PORT_FWD TCP 443 192.168.100.80 8443",
                "ADD_PORT_FWD UDP 53 192.168.100.81 53",
                "ADD_PORT_FWD TCP 80 192.168.100.80 80",
                "ADD_PORT_FWD TCP 443 2001:db8:2::80 443",
                "ADD_PORT_FWD UDP 1000 2001:db8:2::81 1000",
                "ADD_PORT_FWD UDP 1000 2001:db8:2::1 1000",
                "ADD_PORT_FWD TCP 49152 192.168.100.80 1",
                "ADD_PORT_FWD TCP 0 192.168.100.80 1",
                "ADD_PORT_FWD TCP 1001 192.0.2.2 1",
                "ADD_PORT_FWD TCP 1001 192.168.100.255 1",
                "DEL_PORT_FWD TCP 443 192.168.100.80 8443",
                "DEL_PORT_FWD UDP 53 192.168.100.81 53",
                "DEL_PORT_FWD TCP 443 2001:db8:2::80 443",
                "DEL_PORT_FWD TCP 80 192.168.100.80 80",
                "",
                "\u{0}\u{1} garbage",
                "REBOOT",
            ];
            let seq = match rng.below(8) {
                0 => seen.issued.wrapping_sub(1),
                1 => seen.issued.wrapping_add(1),
                2 => rng.u64(),
                _ => seen.issued,
            };
            let key = crypto::subkey(&PSK, &seen.salt);
            let mut buf = [0u8; 256];
            let n = seal(
                &key,
                Direction::Request,
                seq,
                rng.pick(&cmds).as_bytes(),
                &mut buf,
            )
            .unwrap();
            buf[..n].to_vec()
        }
    }
}

fn generate(rng: &mut Rng, seen: &Seen, from: usize, mac: Mac) -> Vec<u8> {
    let hops = rng.pick(&[64u8, 64, 64, 64, 255, 255, 2, 1, 0]);
    let quote = |rng: &mut Rng| -> Vec<u8> {
        // Prefer something the router itself just sent on this or another port.
        let pool = &seen.recent[rng.below(3)];
        if !pool.is_empty() && rng.chance(5, 6) {
            let f = &pool[rng.below(pool.len())];
            let keep = rng.pick(&[28usize, 48, 60, 1500]);
            return f[14.min(f.len())..].iter().copied().take(keep).collect();
        }
        rng.blob(60, 0)
    };
    match rng.below(100) {
        0..=13 => {
            let p = {
                let (s, d) = (port(rng), port(rng));
                tcp_bytes(rng, s, d)
            };
            {
                let (a, z) = ends4(rng, from);
                raw_ip(a, z, TCP, hops, &p)
            }
        }
        14..=24 => {
            let body = rng.blob(30, 0);
            let p = {
                let (s, d) = (port(rng), port(rng));
                udp_bytes(rng, s, d, &body)
            };
            {
                let (a, z) = ends4(rng, from);
                raw_ip(a, z, UDP, hops, &p)
            }
        }
        25..=30 => {
            let mut p = vec![
                rng.pick(&[8, 8, 0, 0, 13, 5]),
                rng.pick(&[0, 0, 0, 1]),
                0,
                0,
            ];
            p.extend_from_slice(&port(rng).to_be_bytes());
            p.extend(rng.blob(20, 2));
            {
                let (a, z) = ends4(rng, from);
                raw_ip(a, z, ICMP, hops, &p)
            }
        }
        31..=38 => {
            let mut p = vec![
                rng.pick(&[3, 3, 11, 12, 4]),
                rng.pick(&[0, 1, 3, 4]),
                0,
                0,
                0,
                0,
                5,
                220,
            ];
            p.extend(quote(rng));
            {
                let (a, z) = ends4(rng, from);
                raw_ip(a, z, ICMP, hops, &p)
            }
        }
        39..=49 => {
            let p = {
                let (s, d) = (port(rng), port(rng));
                tcp_bytes(rng, s, d)
            };
            {
                let (a, z) = ends6(rng, from);
                raw_ip(a, z, TCP, hops, &p)
            }
        }
        50..=58 => {
            let body = rng.blob(30, 0);
            let p = {
                let (s, d) = (port(rng), port(rng));
                udp_bytes(rng, s, d, &body)
            };
            {
                let (a, z) = ends6(rng, from);
                raw_ip(a, z, UDP, hops, &p)
            }
        }
        59..=63 => {
            let mut p = vec![
                rng.pick(&[128, 128, 129, 129, 130, 143]),
                rng.pick(&[0, 0, 0, 1]),
                0,
                0,
            ];
            p.extend_from_slice(&port(rng).to_be_bytes());
            p.extend(rng.blob(20, 2));
            {
                let (a, z) = ends6(rng, from);
                raw_ip(a, z, ICMP6, hops, &p)
            }
        }
        64..=70 => {
            let mut p = vec![rng.pick(&[1, 2, 3, 4]), 0, 0, 0, 0, 0, 5, 220];
            p.extend(quote(rng));
            {
                let (a, z) = ends6(rng, from);
                raw_ip(a, z, ICMP6, hops, &p)
            }
        }
        71..=79 => {
            let p = nd(rng, mac);
            let hops = rng.pick(&[255, 255, 255, 255, 255, 255, 254, 64]);
            let (a, z) = if rng.chance(1, 4) {
                ends6(rng, from)
            } else {
                let own = [link_local(WAN), link_local(LAN), link_local(LAN2)][from];
                let global = [W6, L6, Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1)][from];
                // Aim the destination at the target the message itself names.
                let target = ip6(&p, 8).unwrap_or(own);
                let src = rng.pick(&[
                    link_local(mac),
                    link_local(mac),
                    [R6, H6, H6][from],
                    Ipv6Addr::UNSPECIFIED,
                ]);
                let dst = rng.pick(&[
                    solicited(target),
                    solicited(target),
                    target,
                    own,
                    global,
                    NODES,
                    ROUTERS,
                ]);
                (src.into(), dst.into())
            };
            raw_ip(a, z, ICMP6, hops, &p)
        }
        80..=84 => {
            let mut f = vec![0u8; 14];
            set16(&mut f, 12, ARP).unwrap();
            f.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, rng.pick(&[1, 1, 2, 2, 3])]);
            f.extend_from_slice(&if rng.chance(5, 6) { mac } else { GATE });
            f.extend_from_slice(&v4(rng).octets());
            f.extend_from_slice(&rng.pick(&[[0; 6], WAN, LAN, mac]));
            f.extend_from_slice(&v4(rng).octets());
            f
        }
        85..=88 => {
            let good = from == 0 && rng.chance(1, 2);
            let body = if good {
                dhcp4_good(rng, seen)
            } else {
                dhcp4_bytes(rng, seen, mac)
            };
            let (s, d) = if from == 0 { (67, 68) } else { (68, 67) };
            let p = udp_bytes(rng, s, d, &body);
            let (a, z) = if good {
                // What a server sends: a broadcast, or the leased address.
                (
                    G4.into(),
                    rng.pick(&[Ipv4Addr::BROADCAST, Ipv4Addr::BROADCAST, W4])
                        .into(),
                )
            } else {
                ends4(rng, from)
            };
            raw_ip(a, z, UDP, hops, &p)
        }
        89..=92 => {
            let good = rng.chance(1, 2);
            let body = if good {
                dhcp6_good(rng, seen)
            } else {
                dhcp6_bytes(rng, seen)
            };
            let p = udp_bytes(rng, 547, 546, &body);
            if good {
                raw_ip(
                    link_local(GATE).into(),
                    link_local(WAN).into(),
                    UDP,
                    hops,
                    &p,
                )
            } else {
                let (a, z) = ends6(rng, from);
                raw_ip(a, z, UDP, hops, &p)
            }
        }
        93..=96 => {
            let body = mgmt_bytes(rng, seen);
            let p = {
                let s = port(rng);
                udp_bytes(rng, s, MANAGEMENT_PORT, &body)
            };
            if rng.chance(1, 2) {
                let a = if rng.chance(3, 4) { H4 } else { v4(rng) };
                raw_ip(a.into(), rng.pick(&[L4, L4, L4, W4]).into(), UDP, hops, &p)
            } else {
                let a = if rng.chance(3, 4) {
                    rng.pick(&[H6, link_local(HOST)])
                } else {
                    v6(rng)
                };
                raw_ip(
                    a.into(),
                    rng.pick(&[L6, L6, link_local(LAN), W6]).into(),
                    UDP,
                    hops,
                    &p,
                )
            }
        }
        _ => rng.blob(80, 0),
    }
}

/// Turn a frame the router sent into the reply a peer would plausibly send.
fn reflect(rng: &mut Rng, f: &[u8]) -> Option<Vec<u8>> {
    let ether = word(f, 12)?;
    let b = f.get(14..)?;
    let ip = Ip::parse(ether, b)?;
    let data = b.get(ip.header..ip.len)?;
    let mut p = data.to_vec();
    match ip.proto {
        TCP | UDP => {
            let (s, d) = (word(&p, 0)?, word(&p, 2)?);
            set16(&mut p, 0, d)?;
            set16(&mut p, 2, s)?;
            if ip.proto == TCP {
                *p.get_mut(13)? = rng.pick(&[0x12, 0x12, 0x10, 0x10, 0x18, 0x11, 4, 2]);
            }
        }
        ICMP => *p.get_mut(0)? = rng.pick(&[0, 0, 8]),
        ICMP6 => *p.get_mut(0)? = rng.pick(&[129, 129, 128]),
        _ => return None,
    }
    Some(raw_ip(
        ip.dst,
        ip.src,
        ip.proto,
        rng.pick(&[64, 64, 64, 1]),
        &p,
    ))
}

fn mutate(rng: &mut Rng, f: &mut Vec<u8>) {
    for _ in 0..1 + rng.below(4) {
        if f.is_empty() {
            return;
        }
        match rng.below(7) {
            0 => {
                let i = rng.below(f.len());
                f[i] ^= 1 << rng.below(8);
            }
            1 => {
                let i = rng.below(f.len());
                f[i] = rng.u64() as u8;
            }
            2 => f.truncate(rng.below(f.len() + 1)),
            3 => {
                let n = rng.below(64);
                f.extend(rng.bytes(n));
            }
            4 => {
                let i = rng.below(f.len());
                let v = rng.pick(&[0u16, 0xffff, 0x8000, 1, 0x7fff, 0x0100]);
                let _ = set16(f, i, v);
            }
            5 => {
                let i = rng.below(f.len());
                let n = rng.below(8).min(f.len() - i);
                f[i..i + n].fill(0);
            }
            _ => {
                let n = rng.pick(&[1400usize, 1480, 1500, 1514, 1600, 2034]);
                if f.len() < n {
                    f.resize(n, 0x5a);
                }
            }
        }
    }
    f.truncate(FRAME_SIZE);
}

/// Answer the router's own ARP request or neighbor solicitation as the peer would.
fn answer(raw: &[u8], peer: Mac) -> Option<PacketBuf> {
    let router: Mac = read(raw, 6)?;
    match word(raw, 12)? {
        ARP if word(raw, 20)? == 1 => {
            let (asker, target) = (ip4(raw, 28)?, ip4(raw, 38)?);
            let mut p = arp_frame(peer, target, asker, Some(router))?;
            ethernet(&mut p, peer, router, ARP)?;
            Some(p)
        }
        V6 if raw.get(20) == Some(&ICMP6) && raw.get(54) == Some(&135) => {
            let src = ip6(raw, 22)?;
            if src.is_unspecified() {
                return None;
            }
            let target = ip6(raw, 62)?;
            let mut na = [0u8; 32];
            na[0] = 136;
            na[4] = 0x60;
            put(&mut na, 8, &target.octets())?;
            put(&mut na, 24, &[2, 1])?;
            put(&mut na, 26, &peer)?;
            let mut p = frame(target.into(), src.into(), ICMP6, 255, &na)?;
            ethernet(&mut p, peer, router, V6)?;
            Some(p)
        }
        _ => None,
    }
}

#[derive(Default, Debug)]
struct Coverage {
    injected: u64,
    tx: [u64; 3],
    forwarded_to_wan: u64,
    forwarded_to_lan: u64,
    max_nat: usize,
    max_fw: usize,
    rules_set: u64,
    reboots: u64,
    mgmt_replies: u64,
    v4_changes: u64,
    prefix_changes: u64,
    errors: u64,
    model_checked: u64,
}

struct World {
    r: Box<RouterEngine<64>>,
    nics: Vec<FNic>,
    boot: u32,
    cfg: Config,
    history: Vec<(u64, Option<(Ipv6Addr, u8)>)>,
    step: Vec<Vec<u8>>,
    owned: Vec<IpAddr>,
    /// LAN /64s and the timer tick at which each was last in use.
    lan64: Vec<(u64, u128)>,
    /// Mirror of the engine's 100 ms timer.
    ticks: u64,
    tick_at: u64,
}

impl World {
    fn boot(cfg: Config, ports: usize, boot: u32, now: u64) -> Self {
        let macs = [WAN, LAN, LAN2];
        let nics: Vec<FNic> = (0..ports)
            .map(|i| FNic {
                mac: macs[i],
                up: true,
                full: false,
                rx: VecDeque::new(),
                tx: Vec::new(),
            })
            .collect();
        let mut r: Box<RouterEngine<64>> = Box::default();
        let cfg = Config {
            epoch: boot,
            seed: [boot as u8 | 1; 32],
            ..cfg
        };
        r.start(cfg, &nics, now).unwrap();
        Self {
            r,
            nics,
            boot,
            cfg,
            history: Vec::new(),
            step: Vec::new(),
            owned: Vec::new(),
            lan64: Vec::new(),
            ticks: 0,
            tick_at: 0,
        }
    }
}

fn check_tx(w: &World, port: usize, f: &PacketBuf, wan_only: bool, cov: &mut Coverage) {
    let raw = f.bytes();
    assert!(
        (14..=1514).contains(&raw.len()),
        "frame length {}",
        raw.len()
    );
    assert_eq!(
        &raw[6..12],
        &w.nics[port].mac,
        "source MAC is the port's own"
    );
    let ether = word(raw, 12).unwrap();
    // Addresses owned now or at the start of this poll step (a frame sent in
    // the timer tick may precede an address change later in the same step).
    let own = |a: IpAddr| w.r.owns(a) || w.owned.contains(&a);
    if ether == ARP {
        assert_eq!(raw.len(), 42);
        let sender = ip4(raw, 28).unwrap();
        assert!(own(sender.into()), "ARP sender {sender} on port {port}");
        assert!(!wan_only || port == 0, "WAN input caused ARP on a LAN");
        return;
    }
    assert!(ether == V4 || ether == V6, "ethertype {ether:#x}");
    let ip = Ip::parse(ether, &raw[14..]).expect("router sent an unparseable IP packet");
    assert_eq!(ip.len + 14, raw.len(), "trailer after IP payload");
    let seg = ip.segment(&raw[14..]);
    assert!(
        seg.is_some(),
        "bad transport header/checksum sent on port {port}: {raw:02x?}"
    );
    let seg = seg.unwrap();
    assert!(ip.hops > 0);
    let src_is_router = own(ip.src)
        || matches!(ip.src, IpAddr::V4(a) if a.is_unspecified())
        || matches!(ip.src, IpAddr::V6(a) if a.is_unspecified());
    if !src_is_router {
        if port == 0 {
            cov.forwarded_to_wan += 1;
        } else {
            cov.forwarded_to_lan += 1;
        }
    }
    if port == 0 {
        // Nothing with an RFC1918 LAN source may leave untranslated.
        if let IpAddr::V4(a) = ip.src {
            assert!(
                src_is_router,
                "IPv4 source {a} leaked to WAN; now={} wan={:?} gw={:?} step-inputs={:?} frame={raw:02x?}",
                w.r.now,
                w.r.port(0).unwrap().v4,
                w.r.gw4,
                w.step
            );
            let from_router = seg.src == 68
                || seg.dst == 67
                || matches!((ip.proto, seg.flags), (ICMP, 0 | 3 | 11 | 12));
            let forward = w.r.rules.iter().flatten().any(|r| r.public == seg.src);
            assert!(
                from_router || seg.src >= 49152 || forward,
                "untranslated port {} left the WAN: {raw:02x?}",
                seg.src
            );
        }
        if let IpAddr::V6(a) = ip.src {
            // A packet validated at ingress may wait in the WAN hold queue
            // while its next hop is resolved, across a prefix change or a
            // link flap. The queue gives it up at the third retry, a second
            // apart, which is at most 33 timer ticks later however far the
            // simulated clock jumps in between. Tolerate a LAN /64 that was
            // valid that recently.
            let recent = w
                .lan64
                .iter()
                .any(|(tick, net)| w.ticks - tick <= 34 && a.to_bits() >> 64 == *net);
            assert!(
                src_is_router || recent || w.r.lan_host(a.into()),
                "IPv6 source {a} is neither the router nor a LAN host; now={} tick={} prefix={:?} history={:?} recent={:?} frame={raw:02x?}",
                w.r.now,
                w.ticks,
                w.r.prefix,
                w.history,
                w.lan64
            );
            assert!(
                src_is_router || !a.is_unicast_link_local(),
                "link-local forwarded to WAN"
            );
        }
    } else if wan_only {
        // With every LAN silent, WAN input may only ever cause router-originated
        // RA / DAD traffic on a LAN.
        assert!(
            src_is_router && ip.proto == ICMP6 && matches!(seg.flags, 134 | 135),
            "WAN-only input produced LAN frame: {raw:02x?}"
        );
    }
}

type Tuple = (u8, IpAddr, u16, IpAddr, u16);

/// 5-tuple as the LAN side sees it: (proto, LAN address, LAN port/id, remote, remote port).
fn lan_tuple(raw: &[u8], outbound: bool) -> Option<Tuple> {
    let ether = word(raw, 12)?;
    let b = raw.get(14..)?;
    let ip = Ip::parse(ether, b)?;
    let seg = ip.segment(b)?;
    let (lan, remote) = if outbound {
        (ip.src, ip.dst)
    } else {
        (ip.dst, ip.src)
    };
    match (ip.proto, seg.flags) {
        (TCP | UDP, _) if outbound => Some((ip.proto, lan, seg.src, remote, seg.dst)),
        (TCP | UDP, _) => Some((ip.proto, lan, seg.dst, remote, seg.src)),
        (ICMP, 8) | (ICMP6, 128) if outbound => Some((ip.proto, lan, seg.src, remote, 0)),
        (ICMP, 0) | (ICMP6, 129) if !outbound => Some((ip.proto, lan, seg.src, remote, 0)),
        (ICMP, 3 | 11 | 12) | (ICMP6, 1..=4) if !outbound => {
            // An error is judged by the packet it quotes, which the LAN host sent.
            let q = b.get(ip.header + 8..ip.len)?;
            let (src, dst, proto, at): (IpAddr, IpAddr, u8, usize) = if ether == V4 {
                (ip4(q, 12)?.into(), ip4(q, 16)?.into(), *q.get(9)?, 20)
            } else {
                (ip6(q, 8)?.into(), ip6(q, 24)?.into(), *q.get(6)?, 40)
            };
            let l4 = q.get(at..)?;
            match proto {
                TCP | UDP => Some((proto, src, word(l4, 0)?, dst, word(l4, 2)?)),
                ICMP | ICMP6 => Some((proto, src, word(l4, 4)?, dst, 0)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn run(
    seed: u64,
    iterations: u64,
    wan_only: bool,
    dhcp: bool,
    ports: usize,
    slow: bool,
) -> Coverage {
    run_model(seed, iterations, wan_only, dhcp, ports, slow, false)
}

fn run_model(
    seed: u64,
    iterations: u64,
    wan_only: bool,
    dhcp: bool,
    ports: usize,
    slow: bool,
    model: bool,
) -> Coverage {
    let mut sent: HashSet<Tuple> = HashSet::new();
    let mut rng = Rng(seed | 1);
    let base = Config {
        dhcp4: dhcp,
        dhcp6: dhcp,
        request_na: dhcp,
        key: (!model).then_some(PSK), // no management, hence no forwards, in model mode
        boot_salt: SALT,
        ..config()
    };
    let base = if dhcp && rng.chance(1, 2) {
        Config {
            wan: None,
            wan6: None,
            prefix: None,
            ..base
        }
    } else {
        base
    };
    let mut now = 0u64;
    let mut w = World::boot(base, ports, 15, now);
    let mut seen = Seen {
        salt: SALT,
        ..Seen::default()
    };
    let mut cov = Coverage::default();
    let mut last = (w.r.port(0).unwrap().v4, w.r.prefix);
    let peers = [GATE, HOST, [2, 0, 0, 0, 0, 9]];
    for _ in 0..iterations {
        // Time.
        match if slow {
            4335 + rng.below(1_000_000)
        } else {
            rng.below(100_000)
        } {
            0..=4 => now += rng.below(7_200_000) as u64,
            5..=34 => now += rng.below(300_000) as u64,
            35..=334 => now += 1000 + rng.below(30_000) as u64,
            335..=4334 => now += 100 + rng.below(900) as u64,
            4335..=34_334 => now += 1 + rng.below(20) as u64,
            _ => {}
        }
        // Environment: brief link drops and TX-ring-full episodes.
        for nic in &mut w.nics {
            if !nic.up && rng.chance(1, 20) {
                nic.up = true;
            }
            if nic.full && rng.chance(1, 20) {
                nic.full = false;
            }
        }
        if rng.chance(1, 20_000) {
            let i = rng.below(ports);
            w.nics[i].up = false;
        }
        if rng.chance(1, 5000) {
            let i = rng.below(ports);
            w.nics[i].full = true;
        }
        // One frame.
        let from = if wan_only { 0 } else { rng.below(ports) };
        let mac = if rng.chance(1, 30) {
            rng.pick(&[WAN, LAN, [0xff; 6], [3, 0, 0, 0, 0, 1], [0; 6]])
        } else if rng.chance(1, 10) {
            let mut m: Mac = rng.bytes(6).try_into().unwrap();
            m[0] &= 0xfe;
            m
        } else {
            peers[from]
        };
        seen.issued = w.r.issued;
        let pool = &seen.recent[rng.below(3)];
        let mut f = if !pool.is_empty() && rng.chance(1, 5) {
            let pick = pool[rng.below(pool.len())].clone();
            reflect(&mut rng, &pick).unwrap_or(pick)
        } else {
            generate(&mut rng, &seen, from, mac)
        };
        if rng.chance(1, 3) {
            mutate(&mut rng, &mut f);
        }
        if rng.chance(4, 5) {
            fix(&mut f);
        }
        if f.len() >= 14 {
            let dst: Mac = match rng.below(40) {
                0 => [0xff; 6],
                1 => rng.bytes(6).try_into().unwrap(),
                _ => {
                    let v6dst = (word(&f, 12) == Some(V6)).then(|| ip6(&f, 38)).flatten();
                    match v6dst {
                        Some(a) if a.is_multicast() => multicast_mac(a),
                        _ if word(&f, 12) == Some(ARP) && rng.chance(1, 2) => [0xff; 6],
                        _ if word(&f, 12) == Some(V4)
                            && ip4(&f, 30) == Some(Ipv4Addr::BROADCAST) =>
                        {
                            [0xff; 6]
                        }
                        _ => w.nics[from].mac,
                    }
                }
            };
            f[..6].copy_from_slice(&dst);
            f[6..12].copy_from_slice(&mac);
        }
        if let Some(p) = PacketBuf::from_bytes(&f) {
            if model
                && from != 0
                && let Some(t) = lan_tuple(p.bytes(), true)
            {
                sent.insert(t);
            }
            w.nics[from].rx.push_back(p);
            cov.injected += 1;
        }
        let before = (w.r.active_flows(), w.r.issued, w.r.last_nonce, w.r.rules);
        w.step = w.nics[0].rx.iter().map(|p| p.bytes().to_vec()).collect();
        w.step.insert(
            0,
            std::format!("wan-before={:?}", w.r.port(0).unwrap().v4).into_bytes(),
        );
        w.owned =
            w.r.links()
                .iter()
                .flat_map(|p| {
                    [
                        p.v4.map(|(a, _)| IpAddr::V4(a)),
                        p.link.ready().map(IpAddr::V6),
                        p.global.ready().map(IpAddr::V6),
                    ]
                })
                .flatten()
                .collect();
        for net in
            w.r.links()
                .iter()
                .skip(1)
                .filter_map(|p| p.global.ready())
                .map(|a| a.to_bits() >> 64)
                .collect::<Vec<_>>()
        {
            let t = w.ticks;
            match w.lan64.iter_mut().find(|(_, n)| *n == net) {
                Some(entry) => entry.0 = t,
                None => w.lan64.push((t, net)),
            }
        }
        if now >= w.tick_at {
            w.ticks += 1;
            w.tick_at = now + 100;
        }
        w.r.poll_step(&mut w.nics, now);
        // Invariants on everything transmitted.
        for port in 0..ports {
            let frames = core::mem::take(&mut w.nics[port].tx);
            for f in &frames {
                check_tx(&w, port, f, wan_only, &mut cov);
                if model && port != 0 {
                    let raw = f.bytes();
                    let foreign = matches!(word(raw, 12), Some(V4 | V6))
                        && Ip::parse(word(raw, 12).unwrap(), &raw[14..]).is_some_and(|ip| {
                            let unspecified = match ip.src {
                                IpAddr::V4(a) => a.is_unspecified(),
                                IpAddr::V6(a) => a.is_unspecified(),
                            };
                            !unspecified && !w.r.owns(ip.src)
                        });
                    if foreign {
                        let t = lan_tuple(raw, false);
                        assert!(
                            t.is_some_and(|t| sent.contains(&t)),
                            "delivered to LAN without a matching LAN-initiated tuple: {t:?} {raw:02x?}"
                        );
                        cov.model_checked += 1;
                    }
                }
                cov.tx[port] += 1;
                let raw = f.bytes();
                // The router's own DHCP client, not a forwarded datagram.
                if port == 0
                    && is_udp(f, 68, 67)
                    && (w.r.owns(inspect(f).0.src) || ip4(raw, 26) == Some(Ipv4Addr::UNSPECIFIED))
                    && let Some(x) = long(raw, 46)
                {
                    seen.xid4 = x;
                }
                if port == 0 && is_udp(f, 546, 547) && w.r.owns(inspect(f).0.src) && raw.len() >= 66
                {
                    seen.xid6.copy_from_slice(&raw[63..66]);
                }
                if is_udp(
                    f,
                    MANAGEMENT_PORT,
                    raw.get(36..38)
                        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]])),
                ) {
                    cov.mgmt_replies += 1;
                }
                if word(raw, 12) == Some(V4)
                    && raw.get(23) == Some(&ICMP)
                    && matches!(raw.get(34), Some(3 | 11))
                {
                    cov.errors += 1;
                }
                if (port == 0 || !wan_only)
                    && rng.chance(9, 10)
                    && let Some(reply) = answer(raw, peers[port])
                {
                    w.nics[port].rx.push_back(reply);
                }
                let pool = &mut seen.recent[port];
                if pool.len() < 24 {
                    pool.push(raw.to_vec());
                } else {
                    let i = rng.below(24);
                    pool[i] = raw.to_vec();
                }
            }
        }
        if cov.injected % 257 == 0 {
            w.r.nat.audit();
            w.r.fw.audit();
        }
        let (nat, fw) = w.r.active_flows();
        cov.max_nat = cov.max_nat.max(nat);
        cov.max_fw = cov.max_fw.max(fw);
        if wan_only {
            // Default-deny: WAN input alone never creates state or touches management.
            assert_eq!((nat, fw), (0, 0), "WAN-only input created flow state");
            assert_eq!(
                (w.r.issued, w.r.last_nonce),
                (before.1, before.2),
                "management state moved"
            );
            assert!(w.r.rules == before.3 && !w.r.reboot_requested());
        }
        if w.r.rules != before.3 {
            cov.rules_set += 1;
        }
        let state = (w.r.port(0).unwrap().v4, w.r.prefix);
        if state.0 != last.0 {
            cov.v4_changes += 1;
        }
        if state.1 != last.1 {
            cov.prefix_changes += 1;
            w.history.push((now, last.1));
            if w.history.len() > 4 {
                w.history.remove(0);
            }
        }
        last = state;
        if w.r.reboot_requested() {
            cov.reboots += 1;
            let boot = w.boot + 1;
            w = World::boot(w.cfg, ports, boot, now);
            seen.recent = Default::default();
            last = (w.r.port(0).unwrap().v4, w.r.prefix);
        }
    }
    cov
}

fn iterations() -> u64 {
    std::env::var("FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(40_000)
}

fn seeds() -> Vec<u64> {
    let n: u64 = std::env::var("FUZZ_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    (0..n)
        .map(|i| 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(i + 1))
        .collect()
}

#[test]
fn fuzz_wan_only_cannot_create_state_or_reach_lan() {
    for seed in seeds() {
        for dhcp in [false, true] {
            let cov = run(seed, iterations(), true, dhcp, 3, false);
            println!("wan-only seed={seed:#x} dhcp={dhcp} {cov:?}");
        }
    }
}

#[test]
fn fuzz_both_sides_no_panic_and_wellformed_output() {
    for seed in seeds() {
        for dhcp in [false, true] {
            for (ports, slow) in [(2, false), (3, false), (2, true)] {
                let cov = run(seed ^ 0x55, iterations(), false, dhcp, ports, slow);
                println!("mixed seed={seed:#x} dhcp={dhcp} ports={ports} slow={slow} {cov:?}");
            }
        }
    }
}

#[test]
fn fuzz_model_lan_only_receives_what_it_asked_for() {
    for seed in seeds() {
        for (dhcp, slow) in [(false, false), (true, false), (false, true)] {
            let cov = run_model(seed ^ 0xaa, iterations(), false, dhcp, 2, slow, true);
            println!("model seed={seed:#x} dhcp={dhcp} slow={slow} {cov:?}");
        }
    }
}
