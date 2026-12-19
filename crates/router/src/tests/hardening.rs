//! Each test replays an attack that worked before the corresponding fix.
use super::*;
use crate::flow::Rule;
use std::boxed::Box;

pub(super) fn is_udp(p: &PacketBuf, sport: u16, dport: u16) -> bool {
    let raw = p.bytes();
    let parsed = word(raw, 12).and_then(|ether| {
        let ip = Ip::parse(ether, &raw[14..])?;
        Some((ip.proto, ip.segment(&raw[14..])?))
    });
    parsed.is_some_and(|(proto, s)| proto == UDP && (s.src, s.dst) == (sport, dport))
}

fn last_udp(lab: &Lab, sport: u16, dport: u16) -> PacketBuf {
    lab.nics[0]
        .tx
        .iter()
        .rev()
        .find(|p| is_udp(p, sport, dport))
        .cloned()
        .expect("client transmission")
}

fn rx_from(lab: &mut Lab, i: usize, mac: Mac, mut p: PacketBuf) {
    let ether = word(p.bytes(), 12).unwrap();
    let mut dst = lab.nics[i].mac;
    if ether == V6
        && let Some(a) = ip6(p.bytes(), 38)
        && a.is_multicast()
    {
        dst = multicast_mac(a);
    }
    ethernet(&mut p, mac, dst, ether).unwrap();
    lab.nics[i].rx.push_back(p);
    lab.tick(lab.r.now);
}

fn tcp_at(src: IpAddr, dst: IpAddr, ports: (u16, u16), flags: u8, seq: u32, ack: u32) -> PacketBuf {
    let mut t = [0; 20];
    set16(&mut t, 0, ports.0).unwrap();
    set16(&mut t, 2, ports.1).unwrap();
    set32(&mut t, 4, seq).unwrap();
    set32(&mut t, 8, ack).unwrap();
    t[12] = 0x50;
    t[13] = flags;
    frame(src, dst, TCP, 64, &t).unwrap()
}

fn bootreply(xid: u32, yi: Ipv4Addr, opts: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 240];
    b[..3].copy_from_slice(&[2, 1, 6]);
    b[4..8].copy_from_slice(&xid.to_be_bytes());
    b[16..20].copy_from_slice(&yi.octets());
    b[28..34].copy_from_slice(&WAN);
    b[236..240].copy_from_slice(&[99, 130, 83, 99]);
    b.extend_from_slice(opts);
    b
}

fn dhcp4_options(
    kind: u8,
    server: Ipv4Addr,
    mask: Option<u32>,
    gateway: Option<Ipv4Addr>,
    life: Option<u32>,
) -> Vec<u8> {
    let mut b = vec![53, 1, kind, 54, 4];
    b.extend_from_slice(&server.octets());
    for (tag, value) in [(1, mask), (3, gateway.map(Ipv4Addr::to_bits)), (51, life)] {
        if let Some(value) = value {
            b.extend_from_slice(&[tag, 4]);
            b.extend_from_slice(&value.to_be_bytes());
        }
    }
    b.push(255);
    b
}

/// ADVERTISE (2) or REPLY (7) delegating `prefix`/64 with the given T1 and lifetimes.
fn dhcp6_msg(
    kind: u8,
    xid: &[u8],
    t1: u32,
    prefix: Ipv6Addr,
    preferred: u32,
    valid: u32,
) -> Vec<u8> {
    let mut m = vec![kind];
    m.extend_from_slice(xid);
    m.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1]);
    m.extend_from_slice(&WAN);
    m.extend_from_slice(&[0, 2, 0, 10, 0, 3, 0, 1, 0xde, 0xad, 0xbe, 0xef, 0, 1]);
    m.extend_from_slice(&[0, 25, 0, 41, 0, 0, 0, 1]);
    m.extend_from_slice(&t1.to_be_bytes());
    m.extend_from_slice(&t1.saturating_add(u32::from(t1 != 0)).to_be_bytes());
    m.extend_from_slice(&[0, 26, 0, 25]);
    m.extend_from_slice(&preferred.to_be_bytes());
    m.extend_from_slice(&valid.to_be_bytes());
    m.push(64);
    m.extend_from_slice(&prefix.octets());
    m
}

const EVIL6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0);

#[test]
fn dhcp6_hears_only_link_local_servers_on_the_link_local_address() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        ..config()
    });
    lab.tick(1000);
    lab.neighbors();
    lab.tick(1100);
    let sol = last_udp(&lab, 546, 547);
    let xid = sol.bytes()[63..66].to_vec();
    lab.clear();
    // The right transaction ID and DUID are not enough: a server or relay
    // is on the link, and answers the client's link-local address.
    let advert = dhcp6_msg(2, &xid, 1, EVIL6, 256, 256);
    let gw = link_local(GATE);
    for (src, dst) in [(R6, W6), (R6, link_local(WAN)), (gw, W6)] {
        lab.rx(0, udp(src.into(), dst.into(), 547, 546, &advert).unwrap());
        lab.empty();
    }
    assert_eq!(lab.r.prefix, Some((L6, 56)));
    lab.rx(
        0,
        udp(gw.into(), link_local(WAN).into(), 547, 546, &advert).unwrap(),
    );
    let request = lab.take(0);
    assert_eq!(request.bytes()[62], 3);
    // Each exchange and each boot draws its own ID from the boot entropy.
    assert_ne!(&request.bytes()[63..66], &xid[..]);
    let mut other = Lab::start(Config {
        dhcp6: true,
        seed: [9; 32],
        ..config()
    });
    other.tick(1000);
    other.tick(1100);
    assert_ne!(&last_udp(&other, 546, 547).bytes()[63..66], &xid[..]);
}

#[test]
fn dhcp6_lifetimes_are_capped_and_unset_t1_follows_the_preferred_lifetime() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    lab.tick(1000);
    lab.tick(1100);
    let gw = link_local(GATE);
    let send = |b: &[u8]| udp(gw.into(), link_local(WAN).into(), 547, 546, b).unwrap();
    let exchange = |lab: &mut Lab, preferred: u32, valid: u32| {
        let xid = last_udp(lab, 546, 547).bytes()[63..66].to_vec();
        lab.clear();
        lab.rx(0, send(&dhcp6_msg(2, &xid, 0, EVIL6, preferred, valid)));
        let xid = lab.take(0).bytes()[63..66].to_vec();
        lab.rx(0, send(&dhcp6_msg(7, &xid, 0, EVIL6, preferred, valid)));
        assert_eq!(lab.r.prefix, Some((EVIL6, 64)));
        lab.clear();
    };
    // T1 unset, preferred 600 s of a day-long lifetime: renew at 300 s.
    exchange(&mut lab, 600, 86_400);
    let bound = lab.r.now;
    lab.tick(bound + 299_000);
    assert!(!lab.nics[0].tx.iter().any(|p| is_udp(p, 546, 547)));
    lab.tick(bound + 300_100);
    assert_eq!(last_udp(&lab, 546, 547).bytes()[62], 5);
    // A lifetime of 136 years is trusted for a week: renewal after half of
    // that, and without an answer the delegation ends.
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    lab.tick(1000);
    lab.tick(1100);
    exchange(&mut lab, u32::MAX, u32::MAX);
    let bound = lab.r.now;
    lab.tick(bound + 302_400_100);
    assert_eq!(last_udp(&lab, 546, 547).bytes()[62], 5);
    lab.tick(bound + 604_800_100);
    assert_eq!(lab.r.prefix, None);
}

#[test]
fn dhcp4_beside_a_static_address_takes_only_broadcast_replies_and_caps_the_lease() {
    // The template default dhcp4=true with a static `wan=` fallback.
    let mut lab = Lab::start(Config {
        dhcp4: true,
        ..config()
    });
    let first = long(lab.take(0).bytes(), 46).unwrap();
    lab.tick(1000);
    let xid = long(last_udp(&lab, 68, 67).bytes(), 46).unwrap();
    assert_ne!(xid, first, "a new ID for every DISCOVER");
    lab.neighbors();
    let evil = Ipv4Addr::new(203, 0, 113, 50);
    let offer = bootreply(xid, evil, &[53, 1, 2, 54, 4, 203, 0, 113, 1, 255]);
    // Routed to the static address from anywhere, with the right ID: no.
    lab.rx(0, udp(R4.into(), W4.into(), 67, 68, &offer).unwrap());
    lab.empty();
    // The same offer as a broadcast on the link is what a server sends.
    let all = Ipv4Addr::BROADCAST;
    lab.rx(0, udp(G4.into(), all.into(), 67, 68, &offer).unwrap());
    assert_eq!(lab.take(0).bytes()[284], 3);
    let ack = bootreply(
        xid,
        evil,
        &[
            53, 1, 5, 54, 4, 203, 0, 113, 1, 1, 4, 255, 255, 255, 0, 3, 4, 203, 0, 113, 1, 51, 4,
            255, 255, 255, 255, 58, 4, 255, 255, 255, 253, 59, 4, 255, 255, 255, 254, 255,
        ],
    );
    lab.rx(0, udp(R4.into(), W4.into(), 67, 68, &ack).unwrap());
    assert_eq!(lab.r.port(0).unwrap().v4, Some((W4, 24)));
    lab.rx(0, udp(G4.into(), all.into(), 67, 68, &ack).unwrap());
    assert_eq!(lab.r.port(0).unwrap().v4, Some((evil, 24)));
    // "Forever" is a week: a renewal is attempted halfway, and with no
    // server confirming it the lease ends and the fallback returns.
    let bound = lab.r.now;
    lab.clear();
    lab.tick(bound + 302_400_100);
    let renewing = lab.nics[0]
        .tx
        .iter()
        .any(|p| ip4(p.bytes(), 38) == Some(Ipv4Addr::new(203, 0, 113, 1)));
    assert!(renewing, "resolving the server for a renewal");
    lab.tick(bound + 604_800_100);
    assert_eq!(lab.r.port(0).unwrap().v4, Some((W4, 24)));
}

#[test]
fn dhcp4_renewal_is_answered_at_the_lease_and_cannot_move_it() {
    let mut lab = Lab::start(Config {
        dhcp4: true,
        wan: None,
        ..config()
    });
    let xid = long(lab.take(0).bytes(), 46).unwrap();
    let options = |kind: u8| {
        [
            53, 1, kind, 54, 4, 192, 0, 2, 1, 1, 4, 255, 255, 255, 0, 3, 4, 192, 0, 2, 1, 51, 4, 0,
            0, 0, 16, 58, 4, 0, 0, 0, 8, 59, 4, 0, 0, 0, 14, 255,
        ]
    };
    let all = Ipv4Addr::BROADCAST;
    lab.rx(
        0,
        udp(
            G4.into(),
            all.into(),
            67,
            68,
            &bootreply(xid, W4, &options(2)),
        )
        .unwrap(),
    );
    lab.rx(
        0,
        udp(
            G4.into(),
            all.into(),
            67,
            68,
            &bootreply(xid, W4, &options(5)),
        )
        .unwrap(),
    );
    assert_eq!(lab.r.port(0).unwrap().v4, Some((W4, 24)));
    lab.tick(1000);
    lab.neighbors();
    lab.tick(8000);
    let xid = long(last_udp(&lab, 68, 67).bytes(), 46).unwrap();
    // Renewing. Not a broadcast, and not a different address.
    let elsewhere = Ipv4Addr::new(192, 0, 2, 77);
    lab.rx(
        0,
        udp(
            G4.into(),
            all.into(),
            67,
            68,
            &bootreply(xid, W4, &options(5)),
        )
        .unwrap(),
    );
    lab.rx(
        0,
        udp(
            G4.into(),
            W4.into(),
            67,
            68,
            &bootreply(xid, elsewhere, &options(5)),
        )
        .unwrap(),
    );
    lab.tick(16_100);
    assert_eq!(lab.r.port(0).unwrap().v4, None, "neither renewed the lease");
}

#[test]
fn unusable_dhcp4_offers_do_not_block_a_valid_server() {
    let mut lab = Lab::start(Config {
        wan: None,
        dhcp4: true,
        ..config()
    });
    let xid = long(last_udp(&lab, 68, 67).bytes(), 46).unwrap();
    let all: IpAddr = Ipv4Addr::BROADCAST.into();
    let rogue = Ipv4Addr::new(203, 0, 113, 1);
    lab.clear();
    for (addr, mask, gateway, life) in [
        (H4, None, None, None),
        (H4, Some(0xffff_ff00), Some(L4), Some(3600)),
        (W4, Some(0xff00_ff00), Some(G4), Some(3600)),
        (W4, Some(0), Some(G4), Some(3600)),
        (W4, Some(u32::MAX), Some(G4), Some(3600)),
        (W4, Some(0x8000_0000), Some(G4), Some(3600)),
        (
            Ipv4Addr::new(192, 0, 2, 0),
            Some(0xffff_ff00),
            Some(G4),
            Some(3600),
        ),
        (
            Ipv4Addr::new(192, 0, 2, 255),
            Some(0xffff_ff00),
            Some(G4),
            Some(3600),
        ),
        (W4, Some(0xffff_ff00), Some(W4), Some(3600)),
        (W4, Some(0xffff_ff00), Some(rogue), Some(3600)),
        (W4, None, Some(L4), None),
        (W4, Some(0xffff_ff00), Some(G4), Some(0)),
        (W4, Some(0xffff_ff00), Some(G4), Some(3)),
    ] {
        let options = dhcp4_options(2, rogue, mask, gateway, life);
        lab.rx(
            0,
            udp(G4.into(), all, 67, 68, &bootreply(xid, addr, &options)).unwrap(),
        );
        lab.empty();
        assert_eq!(lab.r.port(0).unwrap().v4, None);
        assert_eq!(lab.r.gw4, None);
    }

    // An offer may leave configuration options for the ACK. It is still
    // selectable when the information it does contain is usable.
    let options = dhcp4_options(2, G4, None, None, None);
    lab.rx(
        0,
        udp(G4.into(), all, 67, 68, &bootreply(xid, W4, &options)).unwrap(),
    );
    let request = lab.take(0);
    assert_eq!(request.bytes()[284], 3);
    assert_eq!(ip4(request.bytes(), 304), Some(W4));
    assert_eq!(lab.r.port(0).unwrap().v4, None);
    let options = dhcp4_options(5, G4, Some(0xffff_ff00), Some(G4), Some(3600));
    lab.rx(
        0,
        udp(G4.into(), all, 67, 68, &bootreply(xid, W4, &options)).unwrap(),
    );
    assert_eq!(lab.r.port(0).unwrap().v4, Some((W4, 24)));
    assert_eq!(lab.r.gw4, Some(G4));
}

#[test]
fn selecting_a_dhcp4_offer_preserves_live_fallback_state() {
    let mut lab = Lab::start(Config {
        dhcp4: true,
        ..config()
    });
    lab.tick(1000);
    let xid = long(last_udp(&lab, 68, 67).bytes(), 46).unwrap();
    lab.neighbors();
    lab.rx(1, udp(H4.into(), R4.into(), 40000, 53, b"query").unwrap());
    lab.take(0);
    assert_eq!(lab.r.active_flows(), (1, 0));
    let server = Ipv4Addr::new(203, 0, 113, 1);
    let addr = Ipv4Addr::new(203, 0, 113, 2);
    let options = dhcp4_options(2, server, Some(0xffff_ff00), Some(server), Some(3600));
    lab.rx(
        0,
        udp(
            G4.into(),
            Ipv4Addr::BROADCAST.into(),
            67,
            68,
            &bootreply(xid, addr, &options),
        )
        .unwrap(),
    );
    assert_eq!(lab.take(0).bytes()[284], 3);
    assert_eq!(lab.r.port(0).unwrap().v4, Some((W4, 24)));
    assert_eq!(lab.r.gw4, Some(G4));
    assert_eq!(lab.r.active_flows(), (1, 0));
}

fn handshake_between(lab: &mut Lab, h: IpAddr, r: IpAddr, w: IpAddr, isn: u32) -> u16 {
    lab.rx(1, tcp_at(h, r, (40000, 443), 2, isn, 0));
    let mapped = inspect(&lab.take(0)).1.src;
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x12, 5000, isn + 1));
    lab.take(1);
    lab.rx(1, tcp_at(h, r, (40000, 443), 0x10, isn + 1, 5001));
    lab.take(0);
    mapped
}

fn handshake(lab: &mut Lab, isn: u32) -> u16 {
    handshake_between(lab, H4.into(), R4.into(), W4.into(), isn)
}

#[test]
fn wan_cannot_reopen_or_refresh_a_closed_outbound_tcp_tuple() {
    for (h, r, w) in [
        (IpAddr::V4(H4), IpAddr::V4(R4), IpAddr::V4(W4)),
        (IpAddr::V6(H6), IpAddr::V6(R6), IpAddr::V6(H6)),
    ] {
        for reset in [true, false] {
            let mut lab = Lab::new();
            lab.neighbors();
            let mapped = handshake_between(&mut lab, h, r, w, 1000);
            lab.rx(
                1,
                tcp_at(
                    h,
                    r,
                    (40000, 443),
                    if reset { 0x14 } else { 0x11 },
                    1001,
                    5001,
                ),
            );
            lab.take(0);
            if !reset {
                lab.rx(0, tcp_at(r, w, (443, mapped), 0x11, 5001, 1002));
                lab.take(1);
            }
            let closed = lab.r.now;
            lab.tick(closed + 5000);
            lab.neighbors();
            lab.rx(0, tcp_at(r, w, (443, mapped), 2, 9000, 0));
            lab.empty();
            assert!(lab.r.rules.iter().all(Option::is_none));
            // Rejection did not replace or refresh the closing entry.
            lab.tick(closed + 30_001);
            lab.neighbors();
            lab.rx(0, tcp_at(r, w, (443, mapped), 2, 9000, 0));
            lab.empty();
            assert_eq!(lab.r.active_flows(), (0, 0));
            lab.r.nat.audit();
            lab.r.fw.audit();
        }
    }
}

#[test]
fn reopening_a_tcp_tuple_reassigns_its_quota() {
    let key = Key {
        proto: TCP,
        lan: H6.into(),
        port: 40000,
        remote: R6.into(),
        service: 443,
    };
    let opener = |lan: bool| lan.then_some(HOST);
    for originally_inbound in [false, true] {
        // One inbound slot: changing direction must release the old owner's
        // share and charge the new one through normal admission.
        let mut flows = Table::<4>::new();
        flows
            .admit(key, 0, flags(2), opener(!originally_inbound), Some(0))
            .unwrap();
        flows.admit(key, 1, flags(4), Some(HOST), None).unwrap();
        flows
            .admit(key, 2, flags(2), opener(originally_inbound), Some(0))
            .unwrap();
        if !originally_inbound {
            assert!(
                !flows.contains(key, 10_002),
                "an unanswered inbound opener expires in 10 s"
            );
        }
        flows.audit();
        let other = Key { port: 40001, ..key };
        flows.admit(other, 3, flags(2), None, Some(0)).unwrap();
        assert_eq!(flows.contains(key, 3), originally_inbound);
        assert!(flows.contains(other, 3));
        flows.audit();
    }
}

#[test]
fn a_current_rule_can_reopen_a_closed_tcp_tuple() {
    for (h, r, w, public) in [
        (IpAddr::V4(H4), IpAddr::V4(R4), IpAddr::V4(W4), 8443),
        (IpAddr::V6(H6), IpAddr::V6(R6), IpAddr::V6(H6), 40000),
    ] {
        let mut lab = Lab::new();
        lab.neighbors();
        handshake_between(&mut lab, h, r, w, 1000);
        lab.rx(1, tcp_at(h, r, (40000, 443), 0x14, 1001, 5001));
        lab.take(0);
        lab.r.rules[0] = Some(Rule {
            proto: TCP,
            public,
            lan: h,
            port: 40000,
        });

        lab.rx(0, tcp_at(r, w, (443, public), 2, 9000, 0));
        let syn = lab.take(1);
        assert_eq!((inspect(&syn).0.dst, inspect(&syn).1.dst), (h, 40000));
        lab.rx(1, tcp_at(h, r, (40000, 443), 0x12, 7000, 9001));
        assert_eq!(inspect(&lab.take(0)).1.src, public);
        lab.rx(0, tcp_at(r, w, (443, public), 0x10, 9001, 7001));
        lab.take(1);
        lab.tick(lab.r.now + 31_000);
        lab.neighbors();
        lab.rx(0, tcp_at(r, w, (443, public), 0x18, 9001, 7001));
        assert_eq!(inspect(&lab.take(1)).1.dst, 40000);
        lab.r.nat.audit();
        lab.r.fw.audit();
    }
}

#[test]
fn forged_reset_or_fin_does_not_shorten_an_established_flow() {
    let (h, r, w): (IpAddr, IpAddr, IpAddr) = (H4.into(), R4.into(), W4.into());
    let mut lab = Lab::new();
    lab.neighbors();
    let mapped = handshake(&mut lab, 1000);
    // Blind: right addresses and ports, a guessed sequence number.
    lab.rx(0, tcp_at(r, w, (443, mapped), 4, 0x7000_0000, 0));
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x11, 0x7000_0000, 1001));
    assert_eq!(
        lab.nics[1].tx.len(),
        2,
        "still delivered: the host judges them"
    );
    lab.tick(lab.r.now + 31_000);
    lab.neighbors();
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x18, 5001, 1001));
    lab.take(1);
    // A reset that fits what the LAN host acknowledged does close it.
    lab.rx(0, tcp_at(r, w, (443, mapped), 4, 5001, 0));
    lab.take(1);
    lab.tick(lab.r.now + 30_001);
    lab.neighbors();
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x18, 5001, 1001));
    lab.rx(1, tcp_at(h, r, (40000, 443), 0x18, 1001, 5001));
    lab.empty();
}

#[test]
fn a_reused_tuple_starts_over_after_a_close() {
    let (h, r, w): (IpAddr, IpAddr, IpAddr) = (H4.into(), R4.into(), W4.into());
    let mut lab = Lab::new();
    lab.neighbors();
    let mapped = handshake(&mut lab, 1000);
    lab.rx(1, tcp_at(h, r, (40000, 443), 0x11, 1001, 5001));
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x11, 5001, 1002));
    lab.clear();
    lab.tick(lab.r.now + 5000);
    assert_eq!(handshake(&mut lab, 90_000), mapped);
    lab.tick(lab.r.now + 31_000);
    lab.neighbors();
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x18, 5001, 90_001));
    lab.take(1);
}

fn big<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap()
}

/// The production-size engine with one WAN and one LAN.
struct Big {
    r: Box<RouterEngine>,
    nics: [MockNic; 2],
}

impl Big {
    fn new() -> Self {
        let mut nics = [MockNic::new(WAN), MockNic::new(LAN)];
        let mut r: Box<RouterEngine> = Box::default();
        r.start(config(), &nics, 0).unwrap();
        r.poll_step(&mut nics, 0);
        r.poll_step(&mut nics, 1000);
        let mut big = Self { r, nics };
        big.rx(1, HOST, arp_frame(HOST, H4, L4, None).unwrap());
        big.rx(0, GATE, arp_frame(GATE, G4, W4, None).unwrap());
        big.clear();
        big
    }

    fn clear(&mut self) {
        for n in &mut self.nics {
            n.tx.clear();
        }
    }

    fn rx(&mut self, i: usize, mac: Mac, mut p: PacketBuf) {
        let ether = word(p.bytes(), 12).unwrap();
        let dst = if ether == ARP {
            BROADCAST
        } else {
            self.nics[i].mac
        };
        ethernet(&mut p, mac, dst, ether).unwrap();
        self.nics[i].rx.push_back(p);
        let now = self.r.now;
        self.r.poll_step(&mut self.nics, now);
    }
}

#[test]
fn spoofed_openers_cannot_lock_a_port_forward() {
    big(|| {
        let (h, w): (IpAddr, IpAddr) = (H4.into(), W4.into());
        let mut lab = Big::new();
        lab.r.rules[0] = Some(Rule {
            proto: TCP,
            public: 443,
            lan: h,
            port: 8443,
        });
        let flood = |lab: &mut Big, from: u32| {
            for n in from..from + 6000 {
                let src: IpAddr = Ipv4Addr::from_bits(0x0b00_0000 + n).into();
                lab.rx(0, GATE, tcp_at(src, w, (50000, 443), 2, 77, 0));
                if lab.nics[1].tx.pop_front().is_some() {
                    // The server answers every SYN. The spoofer never sees
                    // that answer, so its "ACK" cannot acknowledge it.
                    lab.rx(1, HOST, tcp_at(h, src, (8443, 50000), 0x12, 900, 78));
                    lab.rx(0, GATE, tcp_at(src, w, (50000, 443), 0x10, 78, 0x4444_0000));
                }
                lab.clear();
            }
        };
        flood(&mut lab, 0);
        // A genuine client gets in at once, while every slot of the inbound
        // share is held by a spoofed opener the server answered.
        let client: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
        lab.rx(0, GATE, tcp_at(client, w, (51000, 443), 2, 100, 0));
        assert_eq!(lab.nics[1].tx.len(), 1);
        lab.rx(1, HOST, tcp_at(h, client, (8443, 51000), 0x12, 300, 101));
        lab.rx(0, GATE, tcp_at(client, w, (51000, 443), 0x10, 101, 301));
        lab.clear();
        // Once established it is not displaced by more of the same.
        flood(&mut lab, 6000);
        lab.rx(0, GATE, tcp_at(client, w, (51000, 443), 0x18, 101, 301));
        assert_eq!(lab.nics[1].tx.len(), 1);
        assert!(lab.r.active_flows().0 <= 4097);
        lab.r.nat.audit();
    });
}

#[test]
fn one_scanning_lan_host_cannot_starve_the_others() {
    big(|| {
        let mut lab = Big::new();
        let other_ip = Ipv4Addr::new(192, 168, 100, 81);
        let other: Mac = [2, 0, 0, 0, 0, 9];
        lab.rx(1, other, arp_frame(other, other_ip, L4, None).unwrap());
        lab.clear();
        for n in 0..20_000u32 {
            let dst = Ipv4Addr::from_bits(0x0800_0000 + n);
            lab.rx(1, HOST, udp(H4.into(), dst.into(), 1000, 53, b"x").unwrap());
        }
        // The scanner recycles its own share of the table...
        assert_eq!(lab.nics[0].tx.len(), 20_000);
        assert_eq!(lab.r.active_flows().0, 4096);
        lab.r.nat.audit();
        lab.clear();
        // ...and everyone else is unaffected.
        for sport in 20_000..20_200 {
            lab.rx(1, other, tcp(other_ip.into(), R4.into(), sport, 443, 2));
        }
        assert_eq!(lab.nics[0].tx.len(), 200);
    });
}

/// The table hash before it was keyed, as an outsider could compute it.
fn public_hash(proto: u8, lan: IpAddr, port: u16, remote: IpAddr, service: u16) -> usize {
    let mut h = u64::from(proto) << 32 | u64::from(port) << 16 | u64::from(service);
    for addr in [lan, remote] {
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

#[test]
fn table_positions_cannot_be_aimed_from_outside() {
    big(|| {
        let mut lab = Big::new();
        lab.r.rules[0] = Some(Rule {
            proto: UDP,
            public: 4500,
            lan: H4.into(),
            port: 4500,
        });
        let victim_ip = Ipv4Addr::new(192, 168, 100, 81);
        let victim: Mac = [2, 0, 0, 0, 0, 9];
        lab.rx(1, victim, arp_frame(victim, victim_ip, L4, None).unwrap());
        lab.clear();
        // 64 sources that used to land in the probe window of the victim's
        // fixed-port flow, 192.168.100.81:500 -> 198.51.100.10:500.
        let slot = public_hash(UDP, victim_ip.into(), 500, R4.into(), 500) % 16384;
        let aimed: Vec<_> = (0..u32::MAX)
            .flat_map(|host| {
                (1024..1280u16).map(move |p| (Ipv4Addr::from_bits(0x0b00_0000 + host), p))
            })
            .filter(|(src, p)| public_hash(UDP, H4.into(), 4500, (*src).into(), *p) % 16384 == slot)
            .take(64)
            .collect();
        for (src, sport) in &aimed {
            lab.rx(
                0,
                GATE,
                udp((*src).into(), W4.into(), *sport, 4500, b"x").unwrap(),
            );
        }
        lab.clear();
        lab.rx(
            1,
            victim,
            udp(victim_ip.into(), R4.into(), 500, 500, b"ike").unwrap(),
        );
        assert_eq!(lab.nics[0].tx.len(), 1);
    });
    // Nor is the public port a fixed function of the LAN socket any more.
    let port = |seed: u8| {
        let mut lab = Lab::start(Config {
            seed: [seed; 32],
            ..config()
        });
        lab.tick(1000);
        lab.neighbors();
        (0..4u16)
            .map(|n| {
                lab.rx(1, udp(H4.into(), R4.into(), 4000 + n, 53, b"q").unwrap());
                inspect(&lab.take(0)).1.src
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(port(1), port(1));
    assert_ne!(port(1), port(2));
}

#[test]
fn solicitation_flood_does_not_evict_gateways_in_use() {
    let mut lab = Lab::new();
    lab.neighbors();
    // Both gateways carry traffic.
    lab.rx(1, udp(H4.into(), R4.into(), 4000, 53, b"q").unwrap());
    lab.rx(1, udp(H6.into(), R6.into(), 4000, 53, b"q").unwrap());
    for n in 0..600u16 {
        let [hi, lo] = n.to_be_bytes();
        let mac: Mac = [2, 0, 0, 0x77, hi, lo];
        rx_from(&mut lab, 0, mac, ns(link_local(mac), link_local(WAN), mac));
    }
    let cached = |ip: IpAddr| {
        let cache = &lab.r.port(0).unwrap().cache;
        cache.entries.iter().flatten().any(|e| e.ip == ip)
    };
    assert!(cached(G4.into()) && cached(link_local(GATE).into()));
}

#[test]
fn advertisement_without_override_does_not_replace_a_known_neighbor() {
    let mut lab = Lab::new();
    lab.neighbors();
    let thief: Mac = [2, 0, 0, 0, 0, 0x66];
    let na = |flags: u8| {
        let mut b = [0u8; 32];
        b[0] = 136;
        b[4] = flags;
        put(&mut b, 8, &link_local(GATE).octets()).unwrap();
        put(&mut b, 24, &[2, 1]).unwrap();
        put(&mut b, 26, &thief).unwrap();
        frame(link_local(GATE).into(), NODES.into(), ICMP6, 255, &b).unwrap()
    };
    rx_from(&mut lab, 0, thief, na(0));
    lab.rx(1, udp(H6.into(), R6.into(), 4000, 53, b"q").unwrap());
    assert_eq!(&lab.take(0).bytes()[..6], &GATE);
}

#[test]
fn an_address_conflict_is_probed_again_once_the_claim_stops() {
    let mut lab = Lab::start(config());
    let squatter: Mac = [2, 0, 0, 0, 0, 0x66];
    let mut na = [0u8; 32];
    na[0] = 136;
    na[4] = 0x20;
    put(&mut na, 8, &link_local(WAN).octets()).unwrap();
    put(&mut na, 24, &[2, 1]).unwrap();
    put(&mut na, 26, &squatter).unwrap();
    let claim = frame(link_local(squatter).into(), NODES.into(), ICMP6, 255, &na).unwrap();
    rx_from(&mut lab, 0, squatter, claim);
    for t in (1000..=59_000u64).step_by(1000) {
        lab.tick(t);
    }
    assert_eq!(lab.r.port(0).unwrap().link.ready(), None);
    for t in (60_000..=63_000u64).step_by(100) {
        lab.tick(t);
    }
    assert_eq!(lab.r.port(0).unwrap().link.ready(), Some(link_local(WAN)));
}

#[test]
fn router_solicitations_are_answered_to_the_solicitor_within_a_budget() {
    let mut lab = Lab::new();
    let rs = |src: Ipv6Addr| {
        frame(
            src.into(),
            ROUTERS.into(),
            ICMP6,
            255,
            &[133, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap()
    };
    for _ in 0..500 {
        lab.rx(1, rs(link_local(HOST)));
    }
    assert_eq!(lab.nics[1].tx.len(), 16);
    assert!(lab.nics[1].tx.iter().all(|p| p.bytes()[..6] == HOST));
    lab.clear();
    // From the unspecified address there is nobody to answer: at most one
    // multicast advertisement, three seconds after the last.
    for _ in 0..500 {
        lab.rx(1, rs(Ipv6Addr::UNSPECIFIED));
    }
    lab.empty();
    lab.tick(3900);
    lab.empty();
    lab.tick(4000);
    assert_eq!(lab.nics[1].tx.len(), 1);
    assert_eq!(lab.take(1).bytes()[0], 0x33);
}

fn ra(lifetime: u16, valid: u32) -> [u8; 48] {
    let mut b = [0; 48];
    b[0] = 134;
    set16(&mut b, 6, lifetime).unwrap();
    put(&mut b, 16, &[3, 4, 64, 0xc0]).unwrap();
    set32(&mut b, 20, valid).unwrap();
    put(
        &mut b,
        32,
        &Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0).octets(),
    )
    .unwrap();
    b
}

#[test]
fn a_second_router_cannot_take_the_default_route_or_cut_the_address_lifetime() {
    let mut lab = Lab::start(Config {
        wan6: None,
        ..config()
    });
    lab.tick(1000);
    let (gw, rogue) = (link_local(GATE), link_local([2, 0, 0, 0, 0, 0x66]));
    let from = |src: Ipv6Addr, b: &[u8]| frame(src.into(), NODES.into(), ICMP6, 255, b).unwrap();
    lab.rx(0, from(gw, &ra(1800, 86_400)));
    lab.tick(1100);
    lab.tick(2100);
    let addr = lab.r.port(0).unwrap().global.ready().expect("SLAAC");
    // Another address on the link: neither the route nor the address moves.
    rx_from(
        &mut lab,
        0,
        [2, 0, 0, 0, 0, 0x66],
        from(rogue, &ra(9000, 0)),
    );
    rx_from(&mut lab, 0, [2, 0, 0, 0, 0, 0x66], from(rogue, &ra(0, 0)));
    assert_eq!(lab.r.gw6, Some(gw));
    // Even in the router's name, a zero lifetime leaves two hours.
    lab.rx(0, from(gw, &ra(1800, 0)));
    lab.tick(lab.r.now + 7_100_000);
    assert_eq!(lab.r.port(0).unwrap().global.ready(), Some(addr));
    lab.tick(lab.r.now + 200_000);
    assert_eq!(lab.r.port(0).unwrap().global.ready(), None);
}

#[test]
fn a_lan_prefix_is_never_shared_with_the_wan() {
    // Static LAN prefix as the fallback behind DHCPv6, WAN address by SLAAC.
    let lan2: Mac = [2, 0, 0, 0, 0, 5];
    let mut nics = [MockNic::new(WAN), MockNic::new(LAN), MockNic::new(lan2)];
    let mut r = RouterEngine::<64>::new();
    let cfg = Config {
        dhcp6: true,
        wan6: None,
        ..config()
    };
    r.start(cfg, &nics, 0).unwrap();
    let gw = link_local(GATE);
    let mut now = 0;
    let mut step =
        |r: &mut RouterEngine<64>, nics: &mut [MockNic; 3], dt, wan_in: Option<PacketBuf>| {
            now += dt;
            if let Some(mut p) = wan_in {
                let dst = ip6(p.bytes(), 38).unwrap();
                let mac = if dst.is_multicast() {
                    multicast_mac(dst)
                } else {
                    WAN
                };
                ethernet(&mut p, GATE, mac, V6).unwrap();
                nics[0].rx.push_back(p);
            }
            r.poll_step(nics, now);
            let out: Vec<PacketBuf> = nics[0].tx.drain(..).collect();
            out
        };
    step(&mut r, &mut nics, 0, None);
    step(&mut r, &mut nics, 1000, None);
    let sent = step(&mut r, &mut nics, 100, None);
    let sol = sent.iter().find(|p| is_udp(p, 546, 547)).expect("solicit");
    // A node on the WAN link delegates some other prefix for four seconds...
    let other = Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0);
    let send = |b: &[u8]| udp(gw.into(), link_local(WAN).into(), 547, 546, b).unwrap();
    let advert = dhcp6_msg(2, &sol.bytes()[63..66], 0, other, 4, 4);
    let sent = step(&mut r, &mut nics, 0, Some(send(&advert)));
    let request = sent.iter().find(|p| is_udp(p, 546, 547)).expect("request");
    let reply = dhcp6_msg(7, &request.bytes()[63..66], 0, other, 4, 4);
    step(&mut r, &mut nics, 0, Some(send(&reply)));
    assert_eq!(r.prefix, Some((other, 64)));
    // ...and meanwhile advertises a /64 inside the static fallback prefix.
    let mut b = ra(9000, u32::MAX);
    put(&mut b, 32, &L6.octets()).unwrap();
    let advertisement = frame(gw.into(), NODES.into(), ICMP6, 255, &b).unwrap();
    step(&mut r, &mut nics, 100, Some(advertisement));
    for _ in 0..80 {
        step(&mut r, &mut nics, 100, None);
    }
    // Back on the static prefix, the WAN holds no address inside it, and
    // traffic between the LANs stays on the LANs.
    assert_eq!(r.prefix, Some((L6, 56)));
    assert_eq!(r.port(1).unwrap().global.ready(), Some(L6));
    assert!(
        r.port(0)
            .unwrap()
            .global
            .ready()
            .is_none_or(|a| !prefix6(a, L6, 56))
    );
    let peer: Mac = [2, 0, 0, 0, 0, 6];
    let src = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 9);
    let mut p = udp(src.into(), H6.into(), 4000, 445, b"internal").unwrap();
    ethernet(&mut p, peer, lan2, V6).unwrap();
    for n in &mut nics {
        n.tx.clear();
    }
    nics[2].rx.push_back(p);
    r.poll_step(&mut nics, now);
    assert!(nics[0].tx.is_empty());
    let query = nics[1].tx.pop_front().expect("resolved on the LAN");
    assert_eq!(
        (inspect(&query).1.flags, ip6(query.bytes(), 62)),
        (135, Some(H6))
    );
}

#[test]
fn a_withheld_command_expires_and_a_replayed_handshake_reserves_nothing() {
    let mut lab = Lab::new();
    lab.neighbors();
    let pkt = |b: &[u8]| udp(H4.into(), L4.into(), 17000, MANAGEMENT_PORT, b).unwrap();
    // The request of one CLI run is held back in transit...
    lab.issue(EPOCH + 1);
    let add = request(EPOCH + 1, "ADD_PORT_FWD TCP 22 192.168.100.80 22");
    lab.issue(EPOCH + 2);
    let stats = request(EPOCH + 2, "STATS");
    // ...and is no longer a command once its grant has lapsed. Three
    // seconds on a grant still stands; four seconds after issue it does not.
    lab.tick(lab.r.now + 3000);
    lab.neighbors();
    lab.rx(1, pkt(&stats));
    lab.take(1);
    lab.issue(EPOCH + 3);
    let late = request(EPOCH + 3, "ADD_PORT_FWD TCP 22 192.168.100.80 22");
    lab.tick(lab.r.now + 4001);
    lab.neighbors();
    lab.rx(1, pkt(&add));
    lab.rx(1, pkt(&late));
    lab.empty();
    assert!(lab.r.rules.iter().all(Option::is_none));
    // Everything one CLI run sent, sniffed and replayed. The HELLO is
    // answered with a quote each time, which reserves nothing; the claim
    // named a counter value that its own grant left behind.
    let challenge = [9; 16];
    let hello = mgmt::hello(&[42; 32], &challenge);
    lab.rx(1, pkt(&hello));
    let claim = mgmt::claim(&[42; 32], &challenge, &lab.take(1).bytes()[42..]).unwrap();
    lab.rx(1, pkt(&claim));
    let granted = lab.take(1);
    assert!(mgmt::session(&[42; 32], &challenge, &granted.bytes()[42..]).is_some());
    let before = (lab.r.issued, lab.r.last_nonce);
    assert_eq!(before.0, EPOCH + 4);
    for _ in 0..1000 {
        lab.rx(1, pkt(&hello));
        lab.rx(1, pkt(&claim));
    }
    assert_eq!(lab.nics[1].tx.len(), 1000, "quotes only");
    assert_eq!((lab.r.issued, lab.r.last_nonce), before);
    lab.clear();
    // The administrator is served in the middle of it.
    assert_eq!(lab.command(EPOCH + 5, "STATS")[..6], *b"nat44=");
}

#[test]
fn an_all_zero_echo_reply_carries_a_valid_checksum() {
    let mut lab = Lab::new();
    lab.neighbors();
    // Identifier 0, sequence 0, no payload.
    let ping =
        |dst: Ipv4Addr| frame(H4.into(), dst.into(), ICMP, 64, &[8, 0, 0, 0, 0, 0, 0, 0]).unwrap();
    lab.rx(1, ping(L4));
    assert_eq!(inspect(&lab.take(1)).1.flags, 0);
    lab.rx(1, ping(R4));
    let [hi, lo] = inspect(&lab.take(0)).1.src.to_be_bytes();
    let reply = frame(R4.into(), W4.into(), ICMP, 64, &[0, 0, 0, 0, hi, lo, 0, 0]).unwrap();
    lab.rx(0, reply);
    let back = lab.take(1);
    assert_eq!(inspect(&back).1.flags, 0);
    assert_eq!(&back.bytes()[34..], &[0, 0, 0xff, 0xff, 0, 0, 0, 0]);
}

#[test]
fn a_lan_subnet_source_on_the_wan_is_dropped_whatever_the_host_part() {
    let mut lab = Lab::new();
    lab.neighbors();
    assert_eq!(
        lab.command(EPOCH + 1, "ADD_PORT_FWD UDP 4500 192.168.100.80 4500"),
        b"OK\n"
    );
    for host in [0, 81, 255] {
        let src = Ipv4Addr::new(192, 168, 100, host);
        lab.rx(0, udp(src.into(), W4.into(), 4000, 4500, b"x").unwrap());
        lab.empty();
    }
    lab.rx(0, udp(R4.into(), W4.into(), 4000, 4500, b"x").unwrap());
    lab.take(1);
}

#[test]
fn an_icmp6_error_must_come_from_the_host_the_quoted_packet_reached() {
    let lan2: Mac = [2, 0, 0, 0, 0, 5];
    let peer: Mac = [2, 0, 0, 0, 0, 6];
    let mut nics = [MockNic::new(WAN), MockNic::new(LAN), MockNic::new(lan2)];
    let mut r = RouterEngine::<64>::new();
    r.start(config(), &nics, 0).unwrap();
    r.poll_step(&mut nics, 0);
    r.poll_step(&mut nics, 1000);
    let rx = |r: &mut RouterEngine<64>,
              nics: &mut [MockNic; 3],
              i: usize,
              mac: Mac,
              mut p: PacketBuf| {
        let dst = ip6(p.bytes(), 38).filter(|a| a.is_multicast());
        let to = dst.map_or(nics[i].mac, multicast_mac);
        ethernet(&mut p, mac, to, V6).unwrap();
        nics[i].rx.push_back(p);
        r.poll_step(nics, 1000);
    };
    rx(&mut r, &mut nics, 0, GATE, ns(link_local(GATE), W6, GATE));
    rx(&mut r, &mut nics, 1, HOST, ns(H6, L6, HOST));
    // A host on the first LAN has a flow to a remote peer.
    rx(
        &mut r,
        &mut nics,
        1,
        HOST,
        udp(H6.into(), R6.into(), 4000, 53, b"q").unwrap(),
    );
    rx(
        &mut r,
        &mut nics,
        0,
        GATE,
        udp(R6.into(), H6.into(), 53, 4000, b"a").unwrap(),
    );
    let delivered = nics[1].tx.pop_back().unwrap();
    for n in &mut nics {
        n.tx.clear();
    }
    let mut body = vec![1, 0, 0, 0, 0, 0, 0, 0];
    body.extend_from_slice(&delivered.bytes()[14..]);
    // Another host, on the other LAN, reports that packet as undeliverable.
    let other = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 9);
    rx(
        &mut r,
        &mut nics,
        2,
        peer,
        frame(other.into(), R6.into(), ICMP6, 64, &body).unwrap(),
    );
    assert!(nics[0].tx.is_empty());
    // The host it was addressed to may.
    rx(
        &mut r,
        &mut nics,
        1,
        HOST,
        frame(H6.into(), R6.into(), ICMP6, 64, &body).unwrap(),
    );
    assert_eq!(inspect(&nics[0].tx.pop_front().unwrap()).1.flags, 1);
}

#[test]
fn the_icmp_error_budget_of_one_port_does_not_silence_another() {
    let mut lab = Lab::new();
    lab.neighbors();
    assert_eq!(
        lab.command(EPOCH + 1, "ADD_PORT_FWD UDP 4500 192.168.100.80 4500"),
        b"OK\n"
    );
    lab.tick(lab.r.now + 100);
    let expiring = |src: IpAddr, dst: IpAddr, dport: u16| {
        let u = udp(src, dst, 4000, dport, b"x").unwrap();
        frame(src, dst, UDP, 1, &u.bytes()[34..]).unwrap()
    };
    for _ in 0..40 {
        lab.rx(1, expiring(H4.into(), R4.into(), 53));
    }
    assert_eq!(lab.nics[1].tx.len(), 16);
    lab.rx(0, expiring(R4.into(), W4.into(), 4500));
    assert_eq!(inspect(&lab.take(0)).1.flags, 11);
}

#[test]
fn a_declined_address_is_set_aside() {
    let mut lab = Lab::new();
    let message = |kind: u8, requested: Option<Ipv4Addr>| {
        let mut b = vec![0u8; 240];
        b[..3].copy_from_slice(&[1, 1, 6]);
        b[28..34].copy_from_slice(&HOST);
        b[236..240].copy_from_slice(&[99, 130, 83, 99]);
        b.extend_from_slice(&[53, 1, kind]);
        if let Some(a) = requested {
            b.extend_from_slice(&[50, 4]);
            b.extend_from_slice(&a.octets());
        }
        b.push(255);
        let (any, all) = (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST);
        udp(any.into(), all.into(), 68, 67, &b).unwrap()
    };
    lab.rx(1, message(1, None));
    let offered = ip4(lab.take(1).bytes(), 58).unwrap();
    lab.rx(1, message(3, Some(offered)));
    assert_eq!(lab.take(1).bytes()[284], 5);
    // The client finds the address already in use on the LAN.
    lab.rx(1, message(4, Some(offered)));
    lab.empty();
    lab.rx(1, message(1, None));
    assert_ne!(ip4(lab.take(1).bytes(), 58).unwrap(), offered);
    lab.rx(1, message(3, Some(offered)));
    assert_eq!(lab.take(1).bytes()[284], 6, "not while it is set aside");
    lab.tick(lab.r.now + 601_000);
    lab.clear();
    lab.rx(1, message(3, Some(offered)));
    assert_eq!(
        lab.take(1).bytes()[284],
        5,
        "available again ten minutes on"
    );
}

#[test]
fn validation_covers_every_lan_a_pinned_box_will_create() {
    let three = "ports=02:00:00:00:00:01,02:00:00:00:00:02,02:00:00:00:00:05\n";
    let parse = |text: &str| Config::parse(text).unwrap();
    // The second LAN would be 192.169.0.1, and the third NIC is pinned.
    assert!(parse("lan=192.168.255.1").validate().is_ok());
    assert!(
        parse(&[three, "lan=192.168.255.1"].concat())
            .validate()
            .is_err()
    );
    assert!(parse("lan=192.168.255.1").validate_for(3).is_err());
    let wan = "lan=192.168.100.1\nwan=192.168.101.2/24,192.168.101.1";
    assert!(parse(wan).validate().is_ok());
    assert!(parse(&[three, wan].concat()).validate().is_err());
}

#[test]
fn siphash_2_4_reference_vectors() {
    let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let word = |n: u64| u64::from_le_bytes(core::array::from_fn(|i| (n * 8) as u8 + i as u8));
    assert_eq!(crypto::siphash(key, []), 0x726f_db47_dd0e_0e31);
    assert_eq!(crypto::siphash(key, [word(0)]), 0x93f5_f579_9a93_2462);
    assert_eq!(
        crypto::siphash(key, [word(0), word(1)]),
        0x3f2a_cc7f_57c2_9bdb
    );
    let five = core::array::from_fn::<u64, 5, _>(|i| word(i as u64));
    assert_eq!(crypto::siphash(key, five), 0x0e3e_a96b_5304_a7d0);
}

#[test]
fn a_remote_peer_cannot_hold_flows_open_or_pin_a_lan_hosts_share() {
    big(|| {
        let mut lab = Big::new();
        let server: IpAddr = Ipv4Addr::new(198, 51, 100, 66).into();
        let (h, w): (IpAddr, IpAddr) = (H4.into(), W4.into());
        // A page the host visits has it open flows to one server until its
        // share is spent. The server answers each of them once...
        let mut flows = Vec::new();
        for n in 0..4096u16 {
            let (sport, dport) = (20_000 + n % 64, 1024 + n / 64);
            lab.rx(1, HOST, udp(h, server, sport, dport, b"stun").unwrap());
            let public = inspect(&lab.nics[0].tx.pop_front().unwrap()).1.src;
            lab.rx(0, GATE, udp(server, w, dport, public, b"ok").unwrap());
            flows.push((dport, public));
        }
        assert_eq!(lab.r.active_flows().0, 4096);
        lab.clear();
        let keepalives = |lab: &mut Big| {
            for (dport, public) in &flows {
                lab.rx(
                    0,
                    GATE,
                    udp(server, w, *dport, *public, b"keepalive").unwrap(),
                );
            }
            let delivered = lab.nics[1].tx.len();
            lab.clear();
            delivered
        };
        // ...and from then on keeps every one of them busy from outside.
        // What the host itself has not used for 30 s gives way to what it
        // opens next.
        let start = lab.r.now;
        for (after, base) in [(31_000, 30_000u16), (62_000, 31_000), (93_000, 32_000)] {
            lab.r.poll_step(&mut lab.nics, start + after);
            keepalives(&mut lab);
            for sport in base..base + 200 {
                lab.rx(1, HOST, tcp(h, R4.into(), sport, 443, 2));
            }
            assert_eq!(lab.nics[0].tx.len(), 200);
            lab.clear();
        }
        // Two minutes after the host last sent on them they are gone,
        // whatever arrived in the meantime.
        lab.r.poll_step(&mut lab.nics, start + 119_000);
        assert!(keepalives(&mut lab) > 3000);
        lab.r.poll_step(&mut lab.nics, start + 120_000);
        assert_eq!(keepalives(&mut lab), 0);
        lab.r.nat.audit();
    });
}

#[test]
fn a_closed_tcp_tuple_lingers_once_whoever_keeps_sending() {
    let (h, r, w): (IpAddr, IpAddr, IpAddr) = (H4.into(), R4.into(), W4.into());
    let mut lab = Lab::new();
    lab.neighbors();
    let mapped = handshake(&mut lab, 1000);
    lab.rx(1, tcp_at(h, r, (40000, 443), 0x11, 1001, 5001));
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x11, 5001, 1002));
    lab.clear();
    let closed = lab.r.now;
    // The peer goes on sending, and the host resets every segment.
    for after in [10_000, 20_000, 29_999] {
        lab.tick(closed + after);
        lab.neighbors();
        lab.rx(0, tcp_at(r, w, (443, mapped), 0x18, 5002, 1002));
        assert_eq!(lab.nics[1].tx.len(), 1, "within the linger");
        lab.rx(1, tcp_at(h, r, (40000, 443), 4, 1002, 0));
        lab.clear();
    }
    lab.tick(closed + 30_000);
    lab.neighbors();
    lab.rx(0, tcp_at(r, w, (443, mapped), 0x18, 5002, 1002));
    lab.empty();
    assert_eq!(lab.r.active_flows(), (0, 0));
}

/// A real handshake to the forwarded port, from a host that sees the
/// server's answers. False if the router did not let the SYN through.
fn connect(lab: &mut Big, client: IpAddr, sport: u16) -> bool {
    let (h, w): (IpAddr, IpAddr) = (H4.into(), W4.into());
    lab.rx(0, GATE, tcp_at(client, w, (sport, 443), 2, 77, 0));
    let answered = lab.nics[1].tx.pop_front().is_some();
    if answered {
        lab.rx(1, HOST, tcp_at(h, client, (8443, sport), 0x12, 900, 78));
        lab.rx(0, GATE, tcp_at(client, w, (sport, 443), 0x10, 78, 901));
    }
    lab.clear();
    answered
}

fn forwarding_https() -> Big {
    let mut lab = Big::new();
    lab.r.rules[0] = Some(Rule {
        proto: TCP,
        public: 443,
        lan: H4.into(),
        port: 8443,
    });
    lab
}

#[test]
fn abandoned_connections_cannot_lock_a_port_forward() {
    big(|| {
        let mut lab = forwarding_https();
        // One address opens connections and abandons them, as fast as it
        // likes: its network holds a quarter of the inbound share...
        let one: IpAddr = Ipv4Addr::new(198, 51, 100, 66).into();
        let held = (1024..5120)
            .filter(|sport| connect(&mut lab, one, *sport))
            .count();
        assert_eq!((held, lab.r.active_flows().0), (1024, 1024));
        // ...which leaves everyone else their way in...
        let client: IpAddr = Ipv4Addr::new(203, 0, 113, 7).into();
        assert!(connect(&mut lab, client, 51000));
        // ...and once the server has had nothing to say on them for 30 s,
        // what that network opens next replaces what it abandoned.
        lab.r.poll_step(&mut lab.nics, lab.r.now + 30_000);
        let replaced = (6000..6100)
            .filter(|sport| connect(&mut lab, one, *sport))
            .count();
        assert!(replaced > 90, "{replaced}");
        assert_eq!(lab.r.active_flows().0, 1025);
        // The other client's connection was never touched.
        lab.rx(
            0,
            GATE,
            tcp_at(client, W4.into(), (51000, 443), 0x18, 78, 901),
        );
        assert_eq!(lab.nics[1].tx.len(), 1);
        lab.r.nat.audit();
    });
    // Many networks together do fill the share. Connections just made count
    // as in use, and none of those gives way. They stop counting when the
    // server closes them, or has had nothing to say on them for 30 s: then
    // a newcomer gets in.
    for server_closes in [true, false] {
        big(move || {
            let mut lab = forwarding_https();
            let bots = (0..8u8).map(|net| IpAddr::from(Ipv4Addr::new(198, 18, net, 9)));
            let botnet: Vec<_> = bots
                .flat_map(|bot| (1024..1536).map(move |p| (bot, p)))
                .collect();
            assert!(
                botnet
                    .iter()
                    .all(|(bot, sport)| connect(&mut lab, *bot, *sport))
            );
            assert_eq!(lab.r.active_flows().0, 4096);
            let newcomer: IpAddr = Ipv4Addr::new(203, 0, 113, 8).into();
            assert!(!connect(&mut lab, newcomer, 52000));
            if server_closes {
                for (bot, sport) in &botnet {
                    lab.rx(
                        1,
                        HOST,
                        tcp_at(H4.into(), *bot, (8443, *sport), 0x11, 901, 78),
                    );
                }
                lab.clear();
            } else {
                lab.r.poll_step(&mut lab.nics, lab.r.now + 30_000);
            }
            assert!(connect(&mut lab, newcomer, 52000));
            lab.r.nat.audit();
        });
    }
}

#[test]
fn a_lan_host_is_one_host_however_many_addresses_it_uses() {
    big(|| {
        let mut lab = Big::new();
        let server: IpAddr = Ipv4Addr::new(198, 51, 100, 66).into();
        // One device sends from 250 addresses to a server that answers
        // everything, which makes every flow an established one.
        for n in 0..20_000u32 {
            let src: IpAddr = Ipv4Addr::new(192, 168, 100, 2 + (n % 250) as u8).into();
            let dport = 1024 + (n / 250) as u16;
            lab.rx(1, HOST, udp(src, server, 7000, dport, b"x").unwrap());
            if let Some(out) = lab.nics[0].tx.pop_front() {
                let public = inspect(&out).1.src;
                lab.rx(
                    0,
                    GATE,
                    udp(server, W4.into(), dport, public, b"y").unwrap(),
                );
            }
            lab.clear();
        }
        // It holds one host's share, not the table...
        assert_eq!(lab.r.active_flows().0, 4096);
        lab.r.nat.audit();
        // ...and everyone else is unaffected.
        let other_ip = Ipv4Addr::new(192, 168, 100, 253);
        let other: Mac = [2, 0, 0, 0, 0, 9];
        lab.rx(1, other, arp_frame(other, other_ip, L4, None).unwrap());
        lab.clear();
        for sport in 20_000..20_200 {
            lab.rx(1, other, tcp(other_ip.into(), R4.into(), sport, 443, 2));
        }
        assert_eq!(lab.nics[0].tx.len(), 200);
    });
}

#[test]
fn ipv6_for_a_lan_never_leaves_by_the_wan_whatever_the_state_of_that_lan() {
    let lan2: Mac = [2, 0, 0, 0, 0, 5];
    let peer: Mac = [2, 0, 0, 0, 0, 6];
    let nas = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 0x99);
    let own2 = Ipv6Addr::new(0x2001, 0xdb8, 2, 1, 0, 0, 0, 1);
    let unused = Ipv6Addr::new(0x2001, 0xdb8, 2, 0xff, 0, 0, 0, 9);
    let rx = |r: &mut RouterEngine<64>,
              nics: &mut [MockNic; 3],
              i: usize,
              mac: Mac,
              mut p: PacketBuf| {
        let dst = ip6(p.bytes(), 38).filter(|a| a.is_multicast());
        let to = dst.map_or(nics[i].mac, multicast_mac);
        ethernet(&mut p, mac, to, V6).unwrap();
        nics[i].rx.push_back(p);
        r.poll_step(nics, 1000);
    };
    // The second LAN has no link, or a node on it holds the router's
    // address there. Either way the router has no usable address on it.
    for conflict in [false, true] {
        let mut nics = [MockNic::new(WAN), MockNic::new(LAN), MockNic::new(lan2)];
        nics[2].down = !conflict;
        let mut r = RouterEngine::<64>::new();
        r.start(config(), &nics, 0).unwrap();
        r.poll_step(&mut nics, 0);
        if conflict {
            let mut na = [0u8; 32];
            na[0] = 136;
            na[4] = 0x20;
            put(&mut na, 8, &own2.octets()).unwrap();
            put(&mut na, 24, &[2, 1]).unwrap();
            put(&mut na, 26, &peer).unwrap();
            let mut claim = frame(own2.into(), NODES.into(), ICMP6, 255, &na).unwrap();
            ethernet(&mut claim, peer, multicast_mac(NODES), V6).unwrap();
            nics[2].rx.push_back(claim);
            r.poll_step(&mut nics, 500);
        }
        r.poll_step(&mut nics, 1000);
        assert_eq!(r.port(2).unwrap().global.ready(), None);
        rx(&mut r, &mut nics, 0, GATE, ns(link_local(GATE), W6, GATE));
        rx(&mut r, &mut nics, 1, HOST, ns(H6, L6, HOST));
        r.rules[0] = Some(Rule {
            proto: UDP,
            public: 4500,
            lan: H6.into(),
            port: 4500,
        });
        for n in &mut nics {
            n.tx.clear();
        }
        // To a host on that LAN, to the router's own address there, and to
        // a part of the delegated prefix that no LAN uses.
        for dst in [nas, own2, unused] {
            let p = udp(H6.into(), dst.into(), 4000, 2049, b"internal").unwrap();
            rx(&mut r, &mut nics, 1, HOST, p);
            assert!(nics[0].tx.is_empty(), "{dst} went to the WAN");
        }
        assert_eq!(r.active_flows(), (0, 0));
        // Nor does the WAN speak for any of it, even where a rule lets
        // the rest of the world in.
        for src in [nas, unused, R6] {
            let p = udp(src.into(), H6.into(), 2049, 4500, b"forged").unwrap();
            rx(&mut r, &mut nics, 0, GATE, p);
            assert_eq!(nics[1].tx.len(), usize::from(src == R6), "from {src}");
        }
    }
}

#[test]
fn dhcp6_ignores_an_answer_to_an_exchange_it_has_not_opened() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    // The link-local address has just passed its check. The first SOLICIT
    // follows with the next timer tick, and no transaction ID exists yet.
    lab.tick(1000);
    assert!(!lab.nics[0].tx.iter().any(|p| is_udp(p, 546, 547)));
    lab.clear();
    let from = |b: &[u8]| {
        let (gw, own) = (link_local(GATE), link_local(WAN));
        udp(gw.into(), own.into(), 547, 546, b).unwrap()
    };
    lab.rx(0, from(&dhcp6_msg(2, &[0; 3], 1, EVIL6, 256, 256)));
    lab.empty();
    lab.tick(1100);
    let sol = last_udp(&lab, 546, 547);
    assert_eq!(sol.bytes()[62], 1);
    lab.clear();
    lab.rx(0, from(&dhcp6_msg(2, &[0; 3], 1, EVIL6, 256, 256)));
    lab.empty();
    // The exchange it did open is answered as before.
    let advert = dhcp6_msg(2, &sol.bytes()[63..66], 1, EVIL6, 256, 256);
    lab.rx(0, from(&advert));
    assert_eq!(lab.take(0).bytes()[62], 3);
}

#[test]
fn echo_replies_are_budgeted_per_port_like_errors() {
    let mut lab = Lab::new();
    lab.neighbors();
    // Full-size requests in a third party's name, all within one tick.
    let mut body = vec![8u8, 0, 0, 0, 0, 1, 0, 1];
    body.resize(1472, 0x55);
    let victim: IpAddr = Ipv4Addr::new(203, 0, 113, 9).into();
    for _ in 0..500 {
        lab.rx(0, frame(victim, W4.into(), ICMP, 64, &body).unwrap());
    }
    assert_eq!(lab.nics[0].tx.len(), 16);
    body[0] = 128;
    body.truncate(1408);
    for _ in 0..500 {
        lab.rx(0, frame(R6.into(), W6.into(), ICMP6, 64, &body).unwrap());
    }
    assert_eq!(
        lab.nics[0].tx.len(),
        16,
        "both families share the port's budget"
    );
    // A LAN host's ping is answered all the same, and the WAN again later.
    lab.rx(1, echo(H4.into(), L4.into(), 7, false));
    assert_eq!(inspect(&lab.take(1)).1.flags, 0);
    lab.clear();
    lab.tick(lab.r.now + 100);
    lab.rx(0, echo(R4.into(), W4.into(), 7, false));
    assert_eq!(inspect(&lab.take(0)).1.flags, 0);
}
