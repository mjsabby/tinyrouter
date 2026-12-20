use super::*;
use crate::flow::{Key, Table};
use crate::mgmt::{Direction, open, seal};
use crate::neighbor::{NODES, ROUTERS, arp_frame, link_local, multicast_mac, solicited};
use crate::packet::*;
use core::net::IpAddr;
use std::{collections::VecDeque, vec, vec::Vec};

const WAN: Mac = [2, 0, 0, 0, 0, 1];
const LAN: Mac = [2, 0, 0, 0, 0, 2];
const GATE: Mac = [2, 0, 0, 0, 0, 3];
const HOST: Mac = [2, 0, 0, 0, 0, 4];
const W4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
const L4: Ipv4Addr = Ipv4Addr::new(192, 168, 100, 1);
const H4: Ipv4Addr = Ipv4Addr::new(192, 168, 100, 80);
const G4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const R4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10);
const W6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 2);
const H6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 80);
const L6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 1);
const R6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 80);
const EPOCH: u64 = 15 << 32;
const SALT: [u8; 16] = [0x73; 16];

fn config() -> Config {
    Config {
        wan: Some((W4, 24, G4)),
        wan6: Some((W6, link_local(GATE))),
        prefix: Some((L6, 56)),
        dhcp4: false,
        dhcp6: false,
        key: Some([42; 32]),
        boot_salt: SALT,
        seed: [0x5e; 32],
        epoch: 15,
        ..Config::default()
    }
}

struct MockNic {
    mac: Mac,
    mtu: u16,
    down: bool,
    full: bool,
    rx: VecDeque<PacketBuf>,
    rx_pending: bool,
    staged: VecDeque<PacketBuf>,
    tx: VecDeque<PacketBuf>,
}

impl MockNic {
    fn new(mac: Mac) -> Self {
        Self {
            mac,
            mtu: 1500,
            down: false,
            full: false,
            rx: VecDeque::new(),
            rx_pending: false,
            staged: VecDeque::new(),
            tx: VecDeque::new(),
        }
    }
}

impl NicDriver for MockNic {
    fn mac_addr(&self) -> Mac {
        self.mac
    }
    fn mtu(&self) -> u16 {
        self.mtu
    }
    fn link_up(&self) -> bool {
        !self.down
    }
    fn reclaim_tx(&mut self) {}
    fn try_rx(&mut self) -> Option<PacketBuf> {
        let pkt = self.rx.pop_front()?;
        self.rx_pending = true;
        Some(pkt)
    }
    fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        if self.full {
            return Err(pkt);
        }
        self.staged.push_back(pkt);
        Ok(())
    }
    fn flush(&mut self) -> Doorbells {
        let tx = !self.staged.is_empty();
        if tx {
            self.tx.append(&mut self.staged);
        }
        Doorbells {
            rx: core::mem::take(&mut self.rx_pending),
            tx,
            tx_low: false,
        }
    }
}

struct Lab {
    r: RouterEngine<64>,
    nics: [MockNic; 2],
}

impl Lab {
    fn start(cfg: Config) -> Self {
        let mut nics = [MockNic::new(WAN), MockNic::new(LAN)];
        let mut r = RouterEngine::new();
        r.start(cfg, &nics, 0).unwrap();
        r.poll_step(&mut nics, 0);
        Self { r, nics }
    }

    fn new() -> Self {
        let mut lab = Self::start(config());
        lab.tick(1000);
        lab.clear();
        lab
    }

    fn tick(&mut self, t: u64) {
        self.r.poll_step(&mut self.nics, t);
    }
    fn clear(&mut self) {
        for n in &mut self.nics {
            n.tx.clear();
        }
    }
    fn empty(&self) {
        assert!(self.nics.iter().all(|n| n.tx.is_empty()));
    }

    fn rx(&mut self, i: usize, mut p: PacketBuf) {
        let ether = word(p.bytes(), 12).unwrap();
        let mut dst = self.nics[i].mac;
        if ether == V6
            && let Some(a) = ip6(p.bytes(), 38)
            && a.is_multicast()
        {
            dst = multicast_mac(a);
        }
        ethernet(&mut p, if i == 0 { GATE } else { HOST }, dst, ether).unwrap();
        self.nics[i].rx.push_back(p);
        self.tick(self.r.now);
    }

    fn take(&mut self, i: usize) -> PacketBuf {
        self.nics[i].tx.pop_front().expect("frame not sent")
    }

    fn neighbors(&mut self) {
        self.rx(1, arp_frame(HOST, H4, L4, None).unwrap());
        self.rx(0, arp_frame(GATE, G4, W4, None).unwrap());
        self.rx(1, ns(H6, L6, HOST));
        self.rx(0, ns(link_local(GATE), W6, GATE));
        self.clear();
    }

    /// The CLI's handshake: HELLO for a quote, then the claim for a nonce.
    fn issue(&mut self, seq: u64) -> [u8; 32] {
        let challenge = u128::from(seq).to_le_bytes();
        let exchange = |lab: &mut Self, msg: &[u8]| {
            lab.rx(
                1,
                udp(H4.into(), L4.into(), 17000, MANAGEMENT_PORT, msg).unwrap(),
            );
            let reply = lab.take(1);
            inspect(&reply);
            reply.bytes()[42..].to_vec()
        };
        let quote = exchange(self, &mgmt::hello(&[42; 32], &challenge));
        let claim = mgmt::claim(&[42; 32], &challenge, &quote).unwrap();
        let grant = exchange(self, &claim);
        let (key, n) = mgmt::session(&[42; 32], &challenge, &grant).unwrap();
        assert_eq!(n, seq);
        key
    }

    fn command(&mut self, seq: u64, command: &str) -> Vec<u8> {
        let key = self.issue(seq);
        let body = request(seq, command);
        self.rx(
            1,
            udp(H4.into(), L4.into(), 17000, MANAGEMENT_PORT, &body).unwrap(),
        );
        let mut reply = self.take(1);
        inspect(&reply);
        let (nonce, plain) = open(&key, Direction::Response, &mut reply.bytes_mut()[42..]).unwrap();
        assert_eq!(nonce, seq);
        plain.to_vec()
    }
}

fn request(seq: u64, command: &str) -> Vec<u8> {
    let mut b = [0; 256];
    let len = seal(
        &crypto::subkey(&[42; 32], &SALT),
        Direction::Request,
        seq,
        command.as_bytes(),
        &mut b,
    )
    .unwrap();
    b[..len].to_vec()
}

fn inspect(p: &PacketBuf) -> (Ip, Segment) {
    let raw = p.bytes();
    let ip = Ip::parse(word(raw, 12).unwrap(), &raw[14..]).unwrap();
    assert_eq!(ip.len + 14, raw.len());
    (
        ip,
        ip.segment(&raw[14..]).expect("bad L4 checksum or header"),
    )
}

fn ns(src: Ipv6Addr, target: Ipv6Addr, mac: Mac) -> PacketBuf {
    let mut b = [0; 32];
    b[0] = 135;
    b[8..24].copy_from_slice(&target.octets());
    b[24..26].copy_from_slice(&[1, 1]);
    b[26..].copy_from_slice(&mac);
    frame(src.into(), solicited(target).into(), ICMP6, 255, &b).unwrap()
}

fn tcp(src: IpAddr, dst: IpAddr, sport: u16, dport: u16, flags: u8) -> PacketBuf {
    let mut t = [0; 20];
    set16(&mut t, 0, sport).unwrap();
    set16(&mut t, 2, dport).unwrap();
    t[12] = 0x50;
    t[13] = flags;
    frame(src, dst, TCP, 64, &t).unwrap()
}

fn echo(src: IpAddr, dst: IpAddr, id: u16, reply: bool) -> PacketBuf {
    let [hi, lo] = id.to_be_bytes();
    let (proto, kind) = if src.is_ipv4() {
        (ICMP, if reply { 0 } else { 8 })
    } else {
        (ICMP6, if reply { 129 } else { 128 })
    };
    frame(src, dst, proto, 64, &[kind, 0, 0, 0, hi, lo, 0, 1, 2]).unwrap()
}

#[test]
fn interface_pinning_refuses_reordered_or_missing_devices() {
    let cfg = Config::parse("ports=02:00:00:00:00:01,02:00:00:00:00:02").unwrap();
    let mut r = RouterEngine::<8>::new();
    assert!(
        r.start(cfg, &[MockNic::new(WAN), MockNic::new(LAN)], 0)
            .is_err(),
        "no start without boot entropy"
    );
    let cfg = Config {
        seed: [1; 32],
        ..cfg
    };
    assert!(
        r.start(cfg, &[MockNic::new(LAN), MockNic::new(WAN)], 0)
            .is_err()
    );
    assert!(
        r.start(
            cfg,
            &[MockNic::new(WAN), MockNic::new(LAN), MockNic::new(HOST)],
            0
        )
        .is_err()
    );
    r.start(cfg, &[MockNic::new(WAN), MockNic::new(LAN)], 0)
        .unwrap();
    assert!(Config::parse("dhcp4=true\ndhcp4=false").is_none());
}

#[test]
fn local_tcp_is_silent_and_counted_and_echo_still_works() {
    let mut lab = Lab::new();
    for (i, s, d) in [
        (1, IpAddr::V4(H4), IpAddr::V4(L4)),
        (1, H6.into(), L6.into()),
        (0, R4.into(), W4.into()),
        (1, H4.into(), W4.into()),
        (0, R6.into(), L6.into()),
        (1, H6.into(), link_local(LAN).into()),
    ] {
        lab.rx(i, tcp(s, d, 5000, 80, 2));
        lab.empty();
    }
    assert_eq!(lab.r.stats.local_tcp_dropped, 6);
    lab.rx(0, echo(R4.into(), L4.into(), 1, false));
    lab.rx(
        0,
        echo(link_local(GATE).into(), link_local(LAN).into(), 1, false),
    );
    lab.empty();
    for (src, dst, ty) in [
        (IpAddr::V4(H4), IpAddr::V4(L4), 0),
        (H6.into(), L6.into(), 129),
    ] {
        lab.rx(1, echo(src, dst, 234, false));
        let (ip, seg) = inspect(&lab.take(1));
        assert_eq!((ip.src, ip.dst, seg.flags, seg.src), (dst, src, ty, 234));
    }
}

#[test]
fn a_full_burst_and_a_single_remaining_frame_each_publish_once() {
    let mut lab = Lab::new();
    lab.neighbors();
    for n in 0..33u8 {
        let data = [n; 64];
        let mut pkt = udp(H4.into(), R4.into(), 4000, 53, &data[n as usize..]).unwrap();
        ethernet(&mut pkt, HOST, LAN, V4).unwrap();
        lab.nics[1].rx.push_back(pkt);
    }
    let mut scratch = PacketBuf::EMPTY;
    let before = lab.r.stats.ports;
    for (burst, count) in [(1, 32), (2, 33)] {
        lab.r.poll_with_buffer(&mut lab.nics, 1000, &mut scratch);
        let ports = &lab.r.stats.ports;
        assert_eq!(ports[0].tx_db - before[0].tx_db, burst);
        assert_eq!(ports[1].rx_db - before[1].rx_db, burst);
        assert_eq!(ports[1].rx_bursts - before[1].rx_bursts, burst);
        assert_eq!(ports[1].rx_full - before[1].rx_full, 1);
        assert_eq!(lab.nics[0].tx.len(), count);
    }
    for n in 0..33u8 {
        let pkt = lab.take(0);
        assert_eq!(inspect(&pkt).0.src, W4);
        assert_eq!(&pkt.bytes()[42..], &[n; 64][n as usize..]);
    }
}

#[test]
fn perf_distinguishes_repeated_packets_queue_drops_and_flow_expiry() {
    let mut lab = Lab::new();
    lab.neighbors();
    let query = udp(H4.into(), R4.into(), 4000, 53, b"q").unwrap();
    lab.rx(1, query.clone());
    lab.take(0);
    lab.nics[0].full = true;
    lab.rx(1, query);
    lab.empty();
    let report = lab.command(EPOCH + 1, "SHOW_TABLES perf");
    let text = core::str::from_utf8(&report).unwrap();
    assert!(text.contains("nat44_new=1 nat44_expired=0"));
    assert!(text.lines().nth(1).unwrap().contains("tx_drops=1 drops=1"));

    lab.tick(121_001);
    let mut out = [0; mgmt::MAX_TEXT];
    let n = lab.r.serial("perf", &mut out);
    assert!(
        core::str::from_utf8(&out[..n])
            .unwrap()
            .contains("nat44_new=1 nat44_expired=1")
    );
}

#[test]
#[ignore = "host timing only; run with --release -- --ignored --nocapture"]
fn established_nat44_reply_cost() {
    use std::{hint::black_box, time::Instant};

    // Replay a full burst without timing VecDeque operations or packet construction.
    struct Replay {
        mac: Mac,
        input: Option<PacketBuf>,
        sent: usize,
    }

    impl NicDriver for Replay {
        fn mac_addr(&self) -> Mac {
            self.mac
        }
        fn mtu(&self) -> u16 {
            1500
        }
        fn link_up(&self) -> bool {
            true
        }
        fn reclaim_tx(&mut self) {}
        fn try_rx(&mut self) -> Option<PacketBuf> {
            self.input.clone()
        }
        fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
            self.enqueue_tx(&pkt);
            Ok(())
        }
        fn try_rx_into(&mut self, pkt: &mut PacketBuf) -> Option<()> {
            pkt.copy_from(black_box(self.input.as_ref()?.bytes()))
        }
        fn enqueue_tx(&mut self, pkt: &PacketBuf) -> bool {
            black_box(pkt.bytes());
            self.sent += 1;
            true
        }
    }

    for others in [0, 240] {
        let mut lab = Lab::new();
        for ip in (2..=254)
            .map(|n| Ipv4Addr::new(192, 168, 100, n))
            .filter(|&ip| ip != H4)
            .take(others)
        {
            lab.rx(1, arp_frame(HOST, ip, L4, None).unwrap());
            lab.clear();
        }
        lab.neighbors();
        lab.rx(1, udp(H4.into(), R4.into(), 4000, 53, b"query").unwrap());
        let port = inspect(&lab.take(0)).1.src;
        let mut reply = udp(R4.into(), W4.into(), 53, port, &[42; 18]).unwrap();
        ethernet(&mut reply, GATE, WAN, V4).unwrap();
        let mut nics = [WAN, LAN].map(|mac| Replay {
            mac,
            input: None,
            sent: 0,
        });
        nics[0].input = Some(reply);
        let mut scratch = PacketBuf::EMPTY;
        lab.r.poll_with_buffer(&mut nics, 1000, &mut scratch);
        assert_eq!(inspect(&scratch).1.dst, 4000);
        let packets = 10_000 * nics[1].sent;
        let mut samples = [0; 7];
        for ns in &mut samples {
            nics[1].sent = 0;
            let start = Instant::now();
            for _ in 0..10_000 {
                lab.r.poll_with_buffer(&mut nics, 1000, &mut scratch);
            }
            *ns = start.elapsed().as_nanos();
            assert_eq!(nics[1].sent, packets);
        }
        samples.sort_unstable();
        std::println!(
            "LAN neighbors ahead={others}: {:.1} ns/reply",
            samples[3] as f64 / packets as f64
        );
    }
}

#[test]
fn arp_holds_retries_and_nat44_round_trips_all_protocols() {
    let mut lab = Lab::new();
    lab.rx(1, arp_frame(HOST, H4, L4, None).unwrap());
    let arp = lab.take(1);
    assert_eq!(ip4(arp.bytes(), 28), Some(L4));
    assert_eq!(word(arp.bytes(), 20), Some(2));
    for proto in [TCP, UDP, ICMP] {
        let p = match proto {
            TCP => tcp(H4.into(), R4.into(), 4444, 80, 2),
            UDP => udp(H4.into(), R4.into(), 4444, 80, b"odd").unwrap(),
            _ => echo(H4.into(), R4.into(), 4444, false),
        };
        lab.rx(1, p);
        if proto == TCP {
            for t in [1000, 2000] {
                lab.tick(t);
                let arp = lab.take(0);
                assert_eq!(word(arp.bytes(), 12), Some(ARP));
                assert_eq!(ip4(arp.bytes(), 38), Some(G4));
                lab.empty();
            }
            lab.rx(0, arp_frame(GATE, G4, W4, Some(WAN)).unwrap());
        }
        let sent = lab.take(0);
        assert_eq!(&sent.bytes()[..6], &GATE);
        let (ip, seg) = inspect(&sent);
        assert_eq!(
            (ip.src, ip.dst, ip.hops, ip.proto),
            (W4.into(), R4.into(), 63, proto)
        );
        let mapped = seg.src;
        assert!(mapped >= 49152);
        let reply = match proto {
            TCP => tcp(R4.into(), W4.into(), 80, mapped, 0x12),
            UDP => udp(R4.into(), W4.into(), 80, mapped, b"response").unwrap(),
            _ => echo(R4.into(), W4.into(), mapped, true),
        };
        lab.rx(0, reply);
        let received = lab.take(1);
        assert_eq!(&received.bytes()[..6], &HOST);
        let (back, seg) = inspect(&received);
        assert_eq!((back.src, back.dst, back.hops), (R4.into(), H4.into(), 63));
        assert_eq!(if proto == ICMP { seg.src } else { seg.dst }, 4444);
        lab.empty();
    }
    assert_eq!(lab.r.active_flows(), (3, 0));
    lab.tick(33_000);
    assert_eq!(lab.r.active_flows(), (2, 0));
    lab.tick(63_000);
    assert_eq!(lab.r.active_flows(), (1, 0));
    lab.tick(123_000);
    assert_eq!(lab.r.active_flows(), (0, 0));
}

#[test]
fn full_hold_queue_still_queries_new_neighbors_and_stale_arp_reprobes() {
    let mut lab = Lab::new();
    for n in 10..15 {
        let dst = Ipv4Addr::new(192, 0, 2, n);
        lab.rx(1, udp(H4.into(), dst.into(), 5001, 53, b"q").unwrap());
        assert_eq!(ip4(lab.take(0).bytes(), 38), Some(dst));
    }
    let last = Ipv4Addr::new(192, 0, 2, 14);
    lab.rx(0, arp_frame(GATE, last, W4, Some(WAN)).unwrap());
    lab.empty();
    lab.rx(1, udp(H4.into(), last.into(), 5001, 53, b"q").unwrap());
    assert_eq!(inspect(&lab.take(0)).0.dst, last);
    lab.tick(301_000);
    assert!(
        lab.nics[0]
            .tx
            .iter()
            .any(|p| ip4(p.bytes(), 38) == Some(last))
    );
    lab.clear();
    lab.rx(1, udp(H4.into(), last.into(), 5001, 53, b"q").unwrap());
    assert_eq!(inspect(&lab.take(0)).0.dst, last);
}

#[test]
fn closed_wan_filter_packet_validation_and_zero_udp4_checksum() {
    let mut lab = Lab::new();
    lab.neighbors();
    let mut p = udp(H4.into(), R4.into(), 123, 53, b"abc").unwrap();
    let mut broken = p.clone();
    broken.bytes_mut()[24] ^= 1;
    lab.rx(1, broken);
    let mut broken = p.clone();
    broken.bytes_mut()[43] ^= 1;
    lab.rx(1, broken);
    for n in 14..p.bytes().len() {
        lab.rx(1, PacketBuf::from_bytes(&p.bytes()[..n]).unwrap());
    }
    lab.rx(0, udp(R4.into(), H4.into(), 53, 123, b"xyz").unwrap());
    lab.rx(0, udp(R4.into(), W4.into(), 53, 49200, b"xyz").unwrap());
    lab.empty();
    assert_eq!(lab.r.active_flows(), (0, 0));
    set16(p.bytes_mut(), 40, 0).unwrap();
    lab.rx(1, p);
    let out = lab.take(0);
    assert_eq!(word(out.bytes(), 40), Some(0));
    let (_, s) = inspect(&out);
    lab.rx(0, udp(R4.into(), W4.into(), 54, s.src, b"xyz").unwrap());
    lab.rx(0, udp(G4.into(), W4.into(), 53, s.src, b"xyz").unwrap());
    lab.empty();
}

#[test]
fn untrackable_headers_cannot_create_forwarding_state() {
    let mut lab = Lab::new();
    lab.neighbors();
    for (src, dst) in [(IpAddr::V4(H4), IpAddr::V4(R4)), (H6.into(), R6.into())] {
        let mut bad_tcp = [0; 20];
        put(&mut bad_tcp, 0, &[0, 80, 0, 90]).unwrap();
        bad_tcp[12] = 0x40;
        bad_tcp[13] = 2;
        lab.rx(1, frame(src, dst, TCP, 64, &bad_tcp).unwrap());
        lab.rx(1, tcp(src, dst, 80, 90, 3));
        lab.rx(
            1,
            frame(src, dst, UDP, 64, &[0, 80, 0, 90, 0, 11, 0, 0]).unwrap(),
        );
    }
    for flags in [0x2000, 1] {
        let mut p = tcp(H4.into(), R4.into(), 1234, 80, 2);
        let h = &mut p.bytes_mut()[14..34];
        set16(h, 6, flags).unwrap();
        set16(h, 10, 0).unwrap();
        let c = checksum(h);
        set16(h, 10, c).unwrap();
        lab.rx(1, p);
    }
    let mut p = tcp(H6.into(), R6.into(), 1234, 80, 2);
    for len in 14..p.bytes().len() {
        lab.rx(1, PacketBuf::from_bytes(&p.bytes()[..len]).unwrap());
    }
    p.bytes_mut()[20] = 44;
    lab.rx(1, p);
    lab.empty();
    assert_eq!(lab.r.active_flows(), (0, 0));
}

#[test]
fn nat_port_is_endpoint_independent_but_filtering_is_not() {
    let mut lab = Lab::new();
    lab.neighbors();
    let peers = [(R4, 53), (G4, 123)];
    let mut port = None;
    for (remote, service) in peers {
        let p = udp(H4.into(), remote.into(), 4040, service, b"q").unwrap();
        let mut padded = [0x99; 60];
        put(&mut padded, 0, p.bytes()).unwrap();
        lab.rx(1, PacketBuf::from_bytes(&padded).unwrap());
        let out = lab.take(0);
        let (_, seg) = inspect(&out);
        assert_eq!(out.bytes().len(), p.bytes().len());
        assert_eq!(*port.get_or_insert(seg.src), seg.src);
    }
    let port = port.unwrap();
    lab.rx(0, udp(R4.into(), W4.into(), 123, port, b"x").unwrap());
    lab.empty();
    for (remote, service) in peers {
        lab.rx(
            0,
            udp(remote.into(), W4.into(), service, port, b"a").unwrap(),
        );
        assert_eq!(inspect(&lab.take(1)).1.dst, 4040);
    }
    // A reply is delivered for as long as the LAN host's own packets keep
    // the flow alive. It does not add to that, undeliverable or valid: a
    // peer cannot hold a mapping open by itself, even on a shared port.
    lab.tick(120_000);
    lab.neighbors();
    let reply = udp(R4.into(), W4.into(), 53, port, b"expired TTL").unwrap();
    lab.rx(
        0,
        frame(R4.into(), W4.into(), UDP, 1, &reply.bytes()[34..]).unwrap(),
    );
    assert_eq!(inspect(&lab.take(0)).1.flags, 11);
    lab.rx(0, udp(G4.into(), W4.into(), 123, port, b"valid").unwrap());
    assert_eq!(inspect(&lab.take(1)).1.dst, 4040);
    lab.tick(121_001);
    assert_eq!(lab.r.active_flows(), (0, 0));
    for (remote, service) in peers {
        lab.rx(
            0,
            udp(remote.into(), W4.into(), service, port, b"late").unwrap(),
        );
    }
    lab.empty();
}

#[test]
fn a_saved_return_slot_cannot_refresh_another_peer_or_an_expired_flow() {
    let mut nat = Table::<1, 1>::new();
    let key = Key {
        proto: UDP,
        lan: H4.into(),
        port: 1234,
        remote: R4.into(),
        service: 53,
    };
    let seg = Segment::default();
    let port = nat.admit(key, 0, seg, Some(HOST), Some(0)).unwrap();
    let reply = Key {
        lan: W4.into(),
        port,
        ..key
    };
    let old = nat.reverse(reply, 1, &[]).unwrap();
    let next = Key {
        service: 123,
        ..key
    };
    assert_eq!(nat.admit(next, 2, seg, Some(HOST), Some(0)), Some(port));
    assert_eq!(nat.admit_inbound(old, 3, seg), None);
    let current = nat
        .reverse(
            Key {
                service: 123,
                ..reply
            },
            4,
            &[],
        )
        .unwrap();
    assert_eq!(nat.admit_inbound(current, 120_002, seg), None);
    assert_eq!(nat.active(120_002), 0);
}

#[test]
fn icmp4_pmtu_requires_active_tuple_and_translates_quoted_headers_both_ways() {
    let mut lab = Lab::new();
    lab.neighbors();
    lab.rx(1, udp(H4.into(), R4.into(), 5050, 53, b"payload").unwrap());
    let upstream = lab.take(0);
    let (_, seg) = inspect(&upstream);
    let error = |src: Ipv4Addr, dst: Ipv4Addr, quote: &[u8]| {
        let mut data = vec![3, 4, 0, 0, 0, 0, 5, 220];
        data.extend_from_slice(quote);
        frame(src.into(), dst.into(), ICMP, 64, &data).unwrap()
    };
    let mut forged = upstream.clone();
    forged.bytes_mut()[37] ^= 1;
    lab.rx(0, error(G4, W4, &forged.bytes()[14..42]));
    lab.empty();
    lab.rx(0, error(G4, W4, &upstream.bytes()[14..]));
    let received = lab.take(1);
    assert_eq!(inspect(&received).0.dst, H4);
    assert_eq!(word(received.bytes(), 40), Some(1500));
    let quoted = &received.bytes()[42..];
    let inner = Ip::parse(V4, quoted).unwrap();
    assert_eq!(inner.src, H4);
    assert_eq!(inner.segment(quoted).unwrap().src, 5050);
    lab.rx(
        0,
        udp(R4.into(), W4.into(), 53, seg.src, b"answer").unwrap(),
    );
    let down = lab.take(1);
    lab.rx(1, error(H4, R4, &down.bytes()[14..]));
    let up = lab.take(0);
    assert_eq!(inspect(&up).0.src, W4);
    let quoted = &up.bytes()[42..];
    let inner = Ip::parse(V4, quoted).unwrap();
    assert_eq!(inner.dst, W4);
    assert_eq!(inner.segment(quoted).unwrap().dst, seg.src);
    lab.rx(1, tcp(H4.into(), R4.into(), 1234, 443, 2));
    let syn = lab.take(0);
    lab.rx(0, error(G4, W4, &syn.bytes()[14..42]));
    let received = lab.take(1);
    assert_eq!(inspect(&received).0.dst, H4);
    assert_eq!(word(received.bytes(), 62), Some(1234));

    // A static forward is not itself proof that the quoted packet was sent.
    assert_eq!(
        lab.command(EPOCH + 1, "ADD_PORT_FWD UDP 1200 192.168.100.80 80"),
        b"OK\n"
    );
    let quote = udp(W4.into(), R4.into(), 1200, 53, b"static").unwrap();
    lab.rx(0, error(G4, W4, &quote.bytes()[14..]));
    lab.empty();
    lab.rx(0, udp(R4.into(), W4.into(), 53, 1200, b"query").unwrap());
    lab.take(1);
    lab.rx(0, error(G4, W4, &quote.bytes()[14..]));
    assert_eq!(word(lab.take(1).bytes(), 62), Some(80));
}

#[test]
fn unanswered_forwards_expire_and_cannot_use_all_outbound_slots() {
    let mut t = Table::<8>::new();
    let quiet = Segment::default();
    let mut key = Key {
        lan: H6.into(),
        port: 53,
        remote: R6.into(),
        service: 1,
        proto: UDP,
    };
    t.admit(key, 0, quiet, None, Some(0)).unwrap();
    t.admit(key, 9000, quiet, None, None).unwrap();
    key.service = 2;
    t.admit(key, 9000, quiet, None, Some(0)).unwrap();
    t.admit(key, 9001, quiet, Some(HOST), Some(0)).unwrap();
    // The inbound quarter is spent. A third opener does not get a third
    // slot: it takes the place of the one that was never answered.
    key.service = 3;
    t.admit(key, 9002, quiet, None, Some(0)).unwrap();
    assert!(!t.contains(Key { service: 1, ..key }, 9002));
    assert!(t.contains(Key { service: 2, ..key }, 9002));
    assert_eq!(t.active(9002), 2);
    key.port = 1234;
    t.admit(key, 9002, quiet, Some(HOST), Some(0)).unwrap();
    t.sweep(19_002);
    assert_eq!(t.active(19_002), 2);
    key.port = 53;
    key.service = 4;
    t.admit(key, 19_003, quiet, None, Some(0)).unwrap();
    assert_eq!(t.active(19_003), 3);
}

#[test]
fn ipv4_ttl_quotes_the_original_packet_before_creating_a_mapping() {
    let mut lab = Lab::new();
    for ttl in [0, 1] {
        let p = frame(H4.into(), R4.into(), ICMP, ttl, &[8, 0, 0, 0, 0, 7, 0, 9]).unwrap();
        let original = p.bytes()[14..].to_vec();
        lab.rx(1, p);
        let reply = lab.take(1);
        let (ip, seg) = inspect(&reply);
        assert_eq!(
            (ip.src, ip.dst, ip.proto, seg.flags),
            (L4.into(), H4.into(), ICMP, 11)
        );
        assert_eq!(&reply.bytes()[42..], original);
    }
    assert_eq!(lab.r.active_flows(), (0, 0));
    lab.empty();
}

#[test]
fn a_connected_lan_route_beats_the_default_without_translation() {
    let other = [2, 0, 0, 0, 0, 5];
    let peer = [2, 0, 0, 0, 0, 6];
    let gateway = Ipv4Addr::new(192, 168, 101, 1);
    let dest = Ipv4Addr::new(192, 168, 101, 2);
    let mut nics = [MockNic::new(WAN), MockNic::new(LAN), MockNic::new(other)];
    let mut r = RouterEngine::<8>::new();
    r.start(config(), &nics, 0).unwrap();
    r.poll_step(&mut nics, 0);
    nics[2]
        .rx
        .push_back(arp_frame(peer, dest, gateway, None).unwrap());
    r.poll_step(&mut nics, 1000);
    assert_eq!(
        r.port(2).unwrap().global.ready(),
        Some(Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1))
    );
    for n in &mut nics {
        n.tx.clear();
    }
    let mut ask = udp(H4.into(), dest.into(), 3210, 53, b"q").unwrap();
    ethernet(&mut ask, HOST, LAN, V4).unwrap();
    nics[1].rx.push_back(ask);
    r.poll_step(&mut nics, 1001);
    let delivered = nics[2].tx.pop_front().unwrap();
    assert_eq!(&delivered.bytes()[..6], &peer);
    let (ip, seg) = inspect(&delivered);
    assert_eq!(
        (ip.src, ip.dst, ip.hops, seg.src),
        (H4.into(), dest.into(), 63, 3210)
    );
    assert_eq!(r.active_flows(), (0, 0));
    assert!(nics[0].tx.is_empty());
    let other_ip = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 2);
    for (i, host, src, dst) in [
        (1, HOST, H6, L6),
        (
            2,
            peer,
            other_ip,
            Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1),
        ),
    ] {
        let mut probe = ns(src, dst, host);
        ethernet(&mut probe, host, multicast_mac(solicited(dst)), V6).unwrap();
        nics[i].rx.push_back(probe);
    }
    r.poll_step(&mut nics, 1002);
    for n in &mut nics {
        n.tx.clear();
    }
    for (i, out, host, src, dst) in [(1, 2, HOST, H6, other_ip), (2, 1, peer, other_ip, H6)] {
        let mut ping = echo(src.into(), dst.into(), 99, i == 2);
        ethernet(&mut ping, host, nics[i].mac, V6).unwrap();
        nics[i].rx.push_back(ping);
        r.poll_step(&mut nics, 1003);
        assert_eq!(inspect(&nics[out].tx.pop_front().unwrap()).0.dst, dst);
    }
    assert_eq!(r.active_flows(), (0, 0));
}

#[test]
fn dad_waits_for_a_successfully_transmitted_solicitation() {
    let mut r = RouterEngine::<8>::new();
    let mut nics = [MockNic::new(WAN), MockNic::new(LAN)];
    nics[1].full = true;
    r.start(config(), &nics, 0).unwrap();
    r.poll_step(&mut nics, 0);
    nics[1].full = false;
    r.poll_step(&mut nics, 1000);
    assert_eq!(r.port(1).unwrap().link.ready(), None);
    assert_eq!(inspect(&nics[1].tx.pop_front().unwrap()).1.flags, 135);
    r.poll_step(&mut nics, 2000);
    assert_eq!(r.port(1).unwrap().link.ready(), Some(link_local(LAN)));
}

#[test]
fn dad_conflict_does_not_publish_or_answer_for_the_duplicate() {
    let mut lab = Lab::start(config());
    lab.clear();
    let mut probe = [0; 24];
    probe[0] = 135;
    put(&mut probe, 8, &L6.octets()).unwrap();
    lab.rx(
        1,
        frame(
            Ipv6Addr::UNSPECIFIED.into(),
            solicited(L6).into(),
            ICMP6,
            255,
            &probe,
        )
        .unwrap(),
    );
    lab.empty();
    lab.tick(1000);
    let ra = lab.take(1);
    assert_eq!(inspect(&ra).1.flags, 134);
    assert_eq!(word(ra.bytes(), 60), Some(0));
    assert!(lab.r.port(1).unwrap().global.ready().is_none());
    lab.clear();
    lab.rx(1, ns(H6, L6, HOST));
    lab.empty();
}

#[test]
fn neighbor_hints_do_not_confuse_same_suffix_hosts_or_survive_a_flush() {
    let mut lab = Lab::new();
    lab.neighbors();
    let other = Ipv6Addr::from_bits(H6.to_bits() + 256);
    for host in [H6, other] {
        lab.rx(1, udp(host.into(), R6.into(), 4000, 53, b"q").unwrap());
        lab.take(0);
    }
    let reply = |host: Ipv6Addr| udp(R6.into(), host.into(), 53, 4000, b"a").unwrap();
    lab.rx(0, reply(H6));
    assert_eq!(inspect(&lab.take(1)).1.dst, 4000);
    lab.rx(0, reply(other));
    let query = lab.take(1);
    assert_eq!(inspect(&query).1.flags, 135);
    assert_eq!(ip6(query.bytes(), 62), Some(other));
    lab.r.port_mut(1).unwrap().cache.flush(true);
    lab.rx(0, reply(H6));
    let query = lab.take(1);
    assert_eq!(inspect(&query).1.flags, 135);
    assert_eq!(ip6(query.bytes(), 62), Some(H6));
    lab.empty();
}

#[test]
fn dad_and_ndp_router_advertisements_and_neighbor_resolution() {
    let mut lab = Lab::start(config());
    let dad = lab.take(1);
    assert_eq!(inspect(&dad).1.flags, 135);
    assert_eq!(ip6(dad.bytes(), 22), Some(Ipv6Addr::UNSPECIFIED));
    assert_eq!(ip6(dad.bytes(), 62), Some(link_local(LAN)));
    lab.clear();
    lab.tick(1000);
    assert_eq!(inspect(&lab.take(0)).1.flags, 133);
    let ra = lab.take(1);
    assert_eq!(inspect(&ra).1.flags, 134);
    assert_eq!(&ra.bytes()[86..90], &[3, 4, 64, 0xc0]);
    assert_eq!(ip6(ra.bytes(), 126), Some(config().dns6));
    let rs = frame(
        link_local(HOST).into(),
        ROUTERS.into(),
        ICMP6,
        255,
        &[133, 0, 0, 0, 0, 0, 0, 0],
    )
    .unwrap();
    lab.rx(1, rs);
    assert_eq!(inspect(&lab.take(1)).1.flags, 134);
    lab.rx(1, ns(H6, L6, HOST));
    let na = lab.take(1);
    assert_eq!(inspect(&na).1.flags, 136);
    assert_eq!(na.bytes()[58], 0xe0);
    lab.rx(1, tcp(H6.into(), R6.into(), 5000, 443, 2));
    let query = lab.take(0);
    assert_eq!(inspect(&query).1.flags, 135);
    assert_eq!(ip6(query.bytes(), 62), Some(link_local(GATE)));
    let mut body = [0; 32];
    body[0] = 136;
    body[4] = 0xe0;
    put(&mut body, 8, &link_local(GATE).octets()).unwrap();
    put(&mut body, 24, &[2, 1]).unwrap();
    put(&mut body, 26, &GATE).unwrap();
    lab.rx(
        0,
        frame(
            link_local(GATE).into(),
            link_local(WAN).into(),
            ICMP6,
            255,
            &body,
        )
        .unwrap(),
    );
    let (ip, s) = inspect(&lab.take(0));
    assert_eq!(
        (ip.src, ip.dst, ip.hops, s.src),
        (H6.into(), R6.into(), 63, 5000)
    );
    lab.rx(0, tcp(R6.into(), H6.into(), 443, 5000, 0x12));
    assert_eq!(inspect(&lab.take(1)).1.dst, 5000);
    lab.rx(0, tcp(R6.into(), H6.into(), 443, 5001, 2));
    lab.rx(0, udp(R6.into(), H6.into(), 123, 5000, b"ignored").unwrap());
    lab.empty();
}

#[test]
fn ipv6_errors_require_a_matching_quoted_flow() {
    let mut lab = Lab::new();
    lab.neighbors();
    let mut hop = tcp(H6.into(), R6.into(), 9000, 80, 2);
    hop.bytes_mut()[21] = 1;
    lab.rx(1, hop);
    assert_eq!(inspect(&lab.take(1)).1.flags, 3);
    lab.rx(1, udp(H6.into(), R6.into(), 1234, 53, &[0; 1453]).unwrap());
    let ptb = lab.take(1);
    assert_eq!(inspect(&ptb).1.flags, 2);
    assert_eq!(long(ptb.bytes(), 58), Some(1500));
    let mut bad = udp(H6.into(), R6.into(), 1234, 53, b"abc").unwrap();
    set16(bad.bytes_mut(), 60, 0).unwrap();
    lab.rx(1, bad);
    for a in [Ipv6Addr::LOCALHOST, link_local(GATE)] {
        lab.rx(1, udp(H6.into(), a.into(), 5300, 53, b"abc").unwrap());
        lab.rx(1, udp(a.into(), R6.into(), 5300, 53, b"abc").unwrap());
    }
    lab.empty();
    lab.rx(1, udp(H6.into(), R6.into(), 2314, 53, b"question").unwrap());
    let sent = lab.take(0);
    lab.rx(0, udp(R6.into(), H6.into(), 53, 2314, b"answer").unwrap());
    assert_eq!(inspect(&lab.take(1)).1.dst, 2314);
    let mut error = vec![0; 8];
    error.extend_from_slice(&sent.bytes()[14..62]);
    for ty in 1..=4 {
        error[0] = ty;
        let transit_router = Ipv6Addr::from_bits(W6.to_bits() + 8);
        lab.rx(
            0,
            frame(transit_router.into(), H6.into(), ICMP6, 64, &error).unwrap(),
        );
        assert_eq!(inspect(&lab.take(1)).1.flags, ty);
    }
    error[49] ^= 1;
    lab.rx(0, frame(R6.into(), H6.into(), ICMP6, 64, &error).unwrap());
    lab.empty();
}

#[test]
fn authenticated_management_ipv4_ipv6_replay_direction_and_port_rules() {
    let mut lab = Lab::new();
    lab.neighbors();
    let seq = EPOCH + 1;
    let msg = request(seq, "STATS");
    let key = lab.issue(seq);
    lab.rx(
        0,
        udp(R4.into(), W4.into(), 1000, MANAGEMENT_PORT, &msg).unwrap(),
    );
    let mut bad = msg.clone();
    bad[9] ^= 1;
    lab.rx(
        1,
        udp(H4.into(), L4.into(), 1000, MANAGEMENT_PORT, &bad).unwrap(),
    );
    lab.rx(
        1,
        udp(
            H4.into(),
            L4.into(),
            1000,
            MANAGEMENT_PORT,
            &request(3, "REBOOT"),
        )
        .unwrap(),
    );
    lab.empty();
    assert!(!lab.r.reboot_requested());
    lab.rx(
        1,
        udp(H4.into(), L4.into(), 1000, MANAGEMENT_PORT, &msg).unwrap(),
    );
    let mut reply = lab.take(1);
    assert!(
        open(&key, Direction::Response, &mut reply.bytes_mut()[42..])
            .unwrap()
            .1
            .starts_with(b"nat44=")
    );
    lab.rx(
        1,
        udp(H6.into(), L6.into(), 1000, MANAGEMENT_PORT, &msg).unwrap(),
    );
    lab.empty();
    lab.issue(seq + 1);
    lab.rx(
        1,
        udp(
            H6.into(),
            L6.into(),
            1000,
            MANAGEMENT_PORT,
            &request(seq + 1, "PING"),
        )
        .unwrap(),
    );
    let mut reply = lab.take(1);
    let wire = &mut reply.bytes_mut()[62..];
    assert!(open(&key, Direction::Request, wire).is_none());
    assert!(
        open(&key, Direction::Response, wire)
            .unwrap()
            .1
            .starts_with(b"uptime_ms=")
    );
    let add = "ADD_PORT_FWD TCP 443 192.168.100.80 8443";
    assert_eq!(lab.command(seq + 2, add), b"OK\n");
    lab.rx(0, tcp(R4.into(), W4.into(), 5555, 443, 2));
    let (ip, s) = inspect(&lab.take(1));
    assert_eq!((ip.dst, s.dst), (H4.into(), 8443));
    lab.rx(1, tcp(H4.into(), R4.into(), 8443, 5555, 0x12));
    assert_eq!(inspect(&lab.take(0)).1.src, 443);
    assert_eq!(
        lab.command(seq + 3, "DEL_PORT_FWD TCP 443 192.168.100.80 8443"),
        b"OK\n"
    );
    lab.rx(0, tcp(R4.into(), W4.into(), 5555, 443, 2));
    lab.empty();
    assert_eq!(
        lab.command(seq + 4, "ADD_PORT_FWD UDP 53 2001:db8:2::50 53"),
        b"OK\n"
    );
    lab.rx(0, udp(R6.into(), H6.into(), 4321, 53, b"q").unwrap());
    assert_eq!(inspect(&lab.take(1)).1.dst, 53);
    assert!(
        lab.command(seq + 5, "SHOW_TABLES reboot")
            .starts_with(b"ERR")
    );
    assert!(!lab.r.reboot_requested());
    assert_eq!(
        lab.command(seq + 6, "SHOW_TABLES rules"),
        b"UDP 53 2001:db8:2::50 53\n"
    );
    assert_eq!(lab.command(seq + 7, "REBOOT"), b"rebooting\n");
    assert!(lab.r.reboot_requested());
}

#[test]
fn session_binding_survives_epoch_rollback_and_rejects_unsolicited_nonces() {
    let mut lab = Lab::start(Config {
        boot_salt: [5; 16],
        ..config()
    });
    lab.tick(1000);
    lab.clear();
    let hello = mgmt::hello(&[42; 32], &[4; 16]);
    let packet = |b: &[u8]| udp(H4.into(), L4.into(), 5001, MANAGEMENT_PORT, b).unwrap();
    let mut bad = hello;
    bad[10] ^= 1;
    lab.rx(1, packet(&bad));
    lab.empty();
    lab.rx(1, packet(&hello));
    let reply = lab.take(1);
    let quote = &reply.bytes()[42..];
    assert!(mgmt::session(&[42; 32], &[4; 16], quote).is_none());
    assert!(mgmt::claim(&[42; 32], &[6; 16], quote).is_none());
    assert!(mgmt::claim(&[43; 32], &[4; 16], quote).is_none());
    let claim = mgmt::claim(&[42; 32], &[4; 16], quote).unwrap();
    let mut bad = claim;
    bad[1] ^= 1;
    lab.rx(1, packet(&bad));
    lab.empty();
    lab.rx(1, packet(&claim));
    let reply = lab.take(1);
    let response = &reply.bytes()[42..];
    assert!(mgmt::claim(&[42; 32], &[4; 16], response).is_none());
    assert!(mgmt::session(&[42; 32], &[6; 16], response).is_none());
    let (fresh, seq) = mgmt::session(&[42; 32], &[4; 16], response).unwrap();
    assert_eq!(seq, EPOCH + 1);
    lab.rx(1, packet(&request(seq, "REBOOT")));
    let mut buf = [0; 64];
    let n = seal(&fresh, Direction::Request, seq + 1, b"REBOOT", &mut buf).unwrap();
    lab.rx(1, packet(&buf[..n]));
    lab.empty();
    assert!(!lab.r.reboot_requested());
    let n = seal(&fresh, Direction::Request, seq, b"PING", &mut buf).unwrap();
    lab.rx(1, packet(&buf[..n]));
    assert_eq!(inspect(&lab.take(1)).1.src, MANAGEMENT_PORT);
}

#[test]
fn inbound_rules_do_not_install_state_for_expired_packets() {
    let mut lab = Lab::new();
    lab.neighbors();
    assert_eq!(
        lab.command(EPOCH + 1, "ADD_PORT_FWD UDP 1200 192.168.100.80 80"),
        b"OK\n"
    );
    assert_eq!(
        lab.command(EPOCH + 2, "ADD_PORT_FWD UDP 1201 192.168.100.80 80"),
        b"ERR rule\n"
    );
    assert_eq!(
        lab.command(EPOCH + 3, "ADD_PORT_FWD UDP 1200 2001:db8:2::50 1200"),
        b"OK\n"
    );
    for (s, d, p) in [
        (IpAddr::V4(R4), IpAddr::V4(W4), 11),
        (R6.into(), H6.into(), 3),
    ] {
        let full = udp(s, d, 5656, 1200, b"test").unwrap();
        let at = if s.is_ipv4() { 34 } else { 54 };
        let pkt = frame(s, d, UDP, 1, &full.bytes()[at..]).unwrap();
        lab.rx(0, pkt);
        assert_eq!(inspect(&lab.take(0)).1.flags, p);
        assert_eq!(lab.r.active_flows(), (0, 0));
    }
    lab.empty();
}

fn flags(flags: u8) -> Segment {
    Segment {
        flags,
        ..Segment::default()
    }
}

#[test]
fn tcp_phases_tombstones_and_saturation() {
    let mut flows = Table::<2>::new();
    let mut k = Key {
        lan: H6.into(),
        remote: R6.into(),
        port: 123,
        service: 80,
        proto: TCP,
    };
    let establish = |flows: &mut Table<2>, k: Key, t: u64| {
        flows.admit(k, t, flags(2), Some(HOST), Some(0))?;
        flows.admit(k, t + 1, flags(0x12), None, None)?;
        flows.admit(k, t + 2, flags(16), Some(HOST), None)
    };
    assert_eq!(flows.admit(k, 0, flags(16), Some(HOST), Some(0)), None);
    establish(&mut flows, k, 0).unwrap();
    assert!(flows.contains(k, 3_600_001));
    assert!(!flows.contains(k, 3_600_002));
    // One side closing does not end the flow. Both do.
    flows.admit(k, 3, flags(0x11), Some(HOST), None).unwrap();
    assert!(flows.contains(k, 30_004));
    flows.admit(k, 4, flags(0x11), None, None).unwrap();
    assert!(flows.contains(k, 30_003) && !flows.contains(k, 30_004));
    let first = k;
    k.port += 1;
    let second = k;
    establish(&mut flows, k, 5).unwrap();
    // A closing or half-open flow gives way to a new one. Established
    // flows never do: with only those left, the table is full.
    k.port += 1;
    establish(&mut flows, k, 8).unwrap();
    assert!(!flows.contains(first, 8) && flows.contains(second, 8));
    k.port += 1;
    assert!(flows.admit(k, 11, flags(2), Some(HOST), Some(0)).is_none());
    // An idle flow's slot is reused once it has expired.
    flows
        .admit(k, 3_600_008, flags(2), Some(HOST), Some(0))
        .unwrap();
    assert!(!flows.contains(second, 3_600_008));
    k.port -= 1;
    assert!(flows.contains(k, 3_600_008));
}

fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| u8::from_str_radix(core::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn hchacha20_draft_section_2_2_1() {
    let key = core::array::from_fn(|i| i as u8);
    let salt = hex("000000090000004a0000000031415927").try_into().unwrap();
    assert_eq!(
        crypto::subkey(&key, &salt).as_slice(),
        hex("82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
    );
}

#[test]
fn rfc8439_aead_section_2_8_2() {
    let key = core::array::from_fn(|i| 128 + i as u8);
    let iv = [7, 0, 0, 0, 64, 65, 66, 67, 68, 69, 70, 71];
    let aad = hex("50515253c0c1c2c3c4c5c6c7");
    let mut data = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    crypto::crypt(&key, &iv, &mut data);
    assert_eq!(
        data.as_slice(),
        hex(concat!(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6",
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36",
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc",
            "3ff4def08e4b7a9de576d26586cec64b6116"
        ))
    );
    assert_eq!(
        crypto::tag(&key, &iv, &aad, &data).as_slice(),
        hex("1ae10b594f09e26a7e902ecbd0600691")
    );
}

#[test]
fn control_wire_matches_independent_aead_vectors() {
    let key = core::array::from_fn(|i| i as u8);
    let seq = 0x0403_0201_0807_0605;
    for (direction, data, wire) in [
        (
            Direction::Request,
            &b"STATS"[..],
            "0105060708010203045c3912190ccb0004c7398e2b3e7560cf8988f2da5e",
        ),
        (
            Direction::Response,
            &[b'x'; 16],
            "01050607080102030461a47f12be1f29ea7a6a0c5f4aa4d2c933a91369faa9af658dbdbe575a7378bd",
        ),
        (
            Direction::Response,
            &[],
            "0105060708010203046ce90479eeaf8e9c8f6e2bb2397773e0",
        ),
    ] {
        let mut buf = [0; 64];
        let n = seal(&key, direction, seq, data, &mut buf).unwrap();
        assert_eq!(&buf[..n], hex(wire));
        for bit in 0..8 * n {
            let mut changed = buf;
            changed[bit / 8] ^= 1 << (bit % 8);
            assert!(open(&key, direction, &mut changed[..n]).is_none());
        }
        assert_eq!(open(&key, direction, &mut buf[..n]), Some((seq, data)));
    }
}

#[test]
fn dhcp4_client_lease_renew_rebind_and_lan_pool() {
    let mut lab = Lab::start(Config {
        dhcp4: true,
        wan: None,
        ..config()
    });
    let discover = lab.take(0);
    assert_eq!(inspect(&discover).1.src, 68);
    let mut offer = discover.bytes()[42..].to_vec();
    assert_eq!(offer[242], 1);
    lab.clear();
    offer[0] = 2;
    offer[3] = 1;
    put(&mut offer, 24, &G4.octets()).unwrap();
    put(&mut offer, 16, &W4.octets()).unwrap();
    put(
        &mut offer,
        240,
        &[
            53, 1, 2, 54, 4, 192, 0, 2, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 0, 2, 1, 51, 4, 0, 0,
            0, 16, 58, 4, 0, 0, 0, 8, 59, 4, 0, 0, 0, 14, 255,
        ],
    )
    .unwrap();
    let reply = |b: &[u8]| udp(G4.into(), Ipv4Addr::BROADCAST.into(), 67, 68, b).unwrap();
    lab.rx(0, reply(&offer));
    assert_eq!(lab.take(0).bytes()[284], 3);
    offer[242] = 5;
    lab.rx(0, reply(&offer));
    lab.tick(1000);
    lab.neighbors();
    lab.tick(8000);
    let renew = lab.take(0);
    assert_eq!(inspect(&renew).0.dst, G4);
    assert_eq!(ip4(renew.bytes(), 54), Some(W4));
    lab.tick(14000);
    assert_eq!(inspect(&lab.take(0)).0.dst, Ipv4Addr::BROADCAST);
    lab.tick(16000);
    assert_eq!(lab.take(0).bytes()[284], 1);
    assert_eq!(lab.r.port(0).unwrap().v4, None);
    let mut req = discover.bytes()[42..].to_vec();
    put(&mut req, 28, &HOST).unwrap();
    let ask = |b: &[u8]| {
        udp(
            Ipv4Addr::UNSPECIFIED.into(),
            Ipv4Addr::BROADCAST.into(),
            68,
            67,
            b,
        )
        .unwrap()
    };
    lab.rx(1, ask(&req));
    let proposal = lab.take(1);
    let a = ip4(proposal.bytes(), 58).unwrap();
    assert!(prefix4(a, L4, 24) && (100..=199).contains(&a.octets()[3]));
    lab.rx(1, ask(&req));
    assert_eq!(ip4(lab.take(1).bytes(), 58), Some(a));
    put(&mut req, 240, &[53, 1, 3, 50, 4, 0, 0, 0, 0, 255]).unwrap();
    put(&mut req, 245, &a.octets()).unwrap();
    lab.rx(1, ask(&req));
    let ack = lab.take(1);
    assert_eq!(ack.bytes()[284], 5);
    assert_eq!(ip4(ack.bytes(), 299), Some(L4));
    assert_eq!(ip4(ack.bytes(), 305), Some(config().dns[0]));
    put(&mut req, 245, &G4.octets()).unwrap();
    lab.rx(1, ask(&req));
    assert_eq!(lab.take(1).bytes()[284], 6);
    put(&mut req, 249, &[54, 4, 192, 168, 100, 2, 255]).unwrap();
    lab.rx(1, ask(&req));
    lab.empty();
}

fn renewing_pd() -> (Lab, Vec<u8>, Ipv6Addr) {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        request_na: true,
        prefix: None,
        wan6: None,
        ..config()
    });
    lab.clear();
    lab.tick(1000);
    lab.clear();
    let gw = link_local(GATE);
    let mut ra = [0; 48];
    ra[0] = 134;
    set16(&mut ra, 6, 12).unwrap();
    put(&mut ra, 16, &[3, 4, 64, 0xc0]).unwrap();
    set32(&mut ra, 20, 12).unwrap();
    set32(&mut ra, 24, 10).unwrap();
    put(&mut ra, 32, &W6.octets()).unwrap();
    lab.rx(0, frame(gw.into(), NODES.into(), ICMP6, 254, &ra).unwrap());
    lab.rx(1, frame(gw.into(), NODES.into(), ICMP6, 255, &ra).unwrap());
    lab.rx(0, frame(R6.into(), NODES.into(), ICMP6, 255, &ra).unwrap());
    assert!(lab.r.gw6.is_none());
    lab.rx(0, frame(gw.into(), NODES.into(), ICMP6, 255, &ra).unwrap());
    lab.tick(1100);
    let sol = lab.take(0);
    assert_eq!(inspect(&sol).1.src, 546);
    assert_eq!(inspect(&sol).0.hops, 1);
    let mut advert = sol.bytes()[62..80].to_vec();
    advert[0] = 2;
    advert.extend_from_slice(&[
        0, 2, 0, 4, 0, 3, 0, 1, 0, 25, 0, 41, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0, 6, 0, 26, 0, 25, 0,
        0, 0, 7, 0, 0, 0, 8, 56,
    ]);
    let base = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0);
    advert.extend_from_slice(&base.octets());
    let send = |b: &[u8]| udp(gw.into(), link_local(WAN).into(), 547, 546, b).unwrap();
    lab.clear();
    lab.rx(0, send(&advert));
    let request = lab.take(0);
    assert_eq!(request.bytes()[62], 3);
    advert[0] = 7;
    advert[1..4].copy_from_slice(&request.bytes()[63..66]);
    // The same IA_PD may withdraw an old subnet while offering its replacement.
    set16(&mut advert, 28, 70).unwrap();
    advert.extend_from_slice(&[0, 26, 0, 25, 0, 0, 0, 0, 0, 0, 0, 0, 56]);
    advert.extend_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 4, 0, 0, 0, 0, 0).octets());
    advert.extend_from_slice(&[0, 3, 0, 40, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 6, 0, 5, 0, 24]);
    advert.extend_from_slice(&W6.octets());
    advert.extend_from_slice(&[0, 0, 0, 7, 0, 0, 0, 8]);
    let mut unrelated = advert.clone();
    unrelated[3] ^= 1;
    lab.rx(0, send(&unrelated));
    assert!(lab.r.prefix.is_none());
    lab.rx(0, send(&advert));
    lab.tick(1200);
    lab.clear();
    lab.tick(2200);
    assert_eq!(lab.r.prefix, Some((base, 56)));
    assert_eq!(lab.r.port(0).unwrap().global.ready(), Some(W6));
    assert_eq!(lab.r.port(1).unwrap().global.ready(), Some(L6));
    let announced = lab.take(1);
    assert_eq!(ip6(announced.bytes(), 102), Some(base));
    lab.rx(1, echo(H6.into(), R6.into(), 12, false));
    assert_eq!(inspect(&lab.take(0)).1.flags, 128);
    lab.tick(4100);
    let renew = lab.take(0);
    assert_eq!(renew.bytes()[62], 5);
    advert[1..4].copy_from_slice(&renew.bytes()[63..66]);
    (lab, advert, base)
}

#[test]
fn dhcp6_no_binding_and_zero_lifetime_withdraw_delegation() {
    for no_binding in [true, false] {
        let (mut lab, mut reply, _) = renewing_pd();
        if no_binding {
            reply.truncate(26);
            reply.extend_from_slice(&[0, 13, 0, 2, 0, 3]);
        } else {
            reply[46..54].fill(0);
        }
        lab.rx(
            0,
            udp(
                link_local(GATE).into(),
                link_local(WAN).into(),
                547,
                546,
                &reply,
            )
            .unwrap(),
        );
        assert!(lab.r.prefix.is_none());
        assert_eq!(lab.r.active_flows(), (0, 0));
        lab.tick(4200);
        assert_eq!(lab.take(0).bytes()[62], 1);
    }
}

#[test]
fn dhcp6_pd_and_ra_install_then_expire_native_routes() {
    let (mut lab, _, base) = renewing_pd();
    lab.tick(7100);
    assert_eq!(lab.take(0).bytes()[62], 6);
    lab.clear();
    lab.tick(9100);
    assert!(lab.r.prefix.is_none());
    assert_eq!(lab.r.active_flows(), (0, 0));
    let withdrawal = lab.take(1);
    assert_eq!(ip6(withdrawal.bytes(), 102), Some(base));
    assert_eq!(&withdrawal.bytes()[90..98], &[0; 8]);
    lab.tick(13000);
    assert!(lab.r.gw6.is_none());
}

mod fuzz;
mod hardening;
mod renumbering;
