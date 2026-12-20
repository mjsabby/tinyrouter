use super::*;
use crate::prefix::MAX_LAN_PREFIXES;
use std::collections::BTreeMap;

fn option(out: &mut Vec<u8>, tag: u16, value: &[u8]) {
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
}

fn dhcp_reply(kind: u8, xid: &[u8], prefix: Ipv6Addr, t1: u32, na: Option<Ipv6Addr>) -> Vec<u8> {
    dhcp_reply_lifetimes(kind, xid, prefix, t1, na, (43_200, 86_400))
}

fn dhcp_reply_lifetimes(
    kind: u8,
    xid: &[u8],
    prefix: Ipv6Addr,
    t1: u32,
    na: Option<Ipv6Addr>,
    (preferred, valid): (u32, u32),
) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(xid);
    let mut duid = vec![0, 3, 0, 1];
    duid.extend_from_slice(&WAN);
    option(&mut out, 1, &duid);
    duid[4..].copy_from_slice(&GATE);
    option(&mut out, 2, &duid);
    let mut ia = Vec::new();
    ia.extend_from_slice(&1u32.to_be_bytes());
    ia.extend_from_slice(&t1.to_be_bytes());
    ia.extend_from_slice(&(t1 + 1).to_be_bytes());
    let mut pd = Vec::new();
    pd.extend_from_slice(&preferred.to_be_bytes());
    pd.extend_from_slice(&valid.to_be_bytes());
    pd.push(64);
    pd.extend_from_slice(&prefix.octets());
    option(&mut ia, 26, &pd);
    option(&mut out, 25, &ia);
    if let Some(addr) = na {
        let mut ia = Vec::new();
        ia.extend_from_slice(&2u32.to_be_bytes());
        ia.extend_from_slice(&1000u32.to_be_bytes());
        ia.extend_from_slice(&1500u32.to_be_bytes());
        let mut value = addr.octets().to_vec();
        value.extend_from_slice(&3600u32.to_be_bytes());
        value.extend_from_slice(&7200u32.to_be_bytes());
        option(&mut ia, 5, &value);
        option(&mut out, 3, &ia);
    }
    out
}

fn control6(lab: &mut Lab, kind: u8) -> PacketBuf {
    let index = lab.nics[0]
        .tx
        .iter()
        .position(|packet| {
            let b = packet.bytes();
            word(b, 12) == Some(V6)
                && b.get(20) == Some(&UDP)
                && word(b, 54) == Some(546)
                && word(b, 56) == Some(547)
                && b.get(62) == Some(&kind)
        })
        .expect("expected DHCPv6 client message");
    lab.nics[0].tx.remove(index).unwrap()
}

fn receive6(lab: &mut Lab, body: &[u8]) {
    lab.rx(
        0,
        udp(
            link_local(GATE).into(),
            link_local(WAN).into(),
            547,
            546,
            body,
        )
        .unwrap(),
    );
}

fn first_prefix(lab: &mut Lab, prefix: Ipv6Addr, t1: u32, na: Option<Ipv6Addr>) -> u64 {
    lab.tick(1000);
    lab.tick(1100);
    let solicit = control6(lab, 1);
    receive6(
        lab,
        &dhcp_reply(2, &solicit.bytes()[63..66], prefix, t1, na),
    );
    let request = control6(lab, 3);
    receive6(
        lab,
        &dhcp_reply(7, &request.bytes()[63..66], prefix, t1, na),
    );
    assert_eq!(lab.r.prefix, Some((prefix, 64)));
    lab.tick(1200);
    lab.tick(2200);
    let ra = lab.nics[1]
        .tx
        .iter()
        .rev()
        .find(|packet| {
            let b = packet.bytes();
            word(b, 12) == Some(V6)
                && b.get(20) == Some(&ICMP6)
                && b.get(54) == Some(&134)
                && ip6(b, 102) == Some(prefix)
        })
        .expect("LAN prefix advertisement");
    let advertised_until = lab.r.now + u64::from(long(ra.bytes(), 90).unwrap()) * 1000;
    lab.clear();
    advertised_until
}

fn renew_prefix(lab: &mut Lab, now: u64, prefix: Ipv6Addr, t1: u32) {
    lab.clear();
    lab.tick(now);
    let renew = control6(lab, 5);
    receive6(
        lab,
        &dhcp_reply(7, &renew.bytes()[63..66], prefix, t1, None),
    );
    assert_eq!(lab.r.prefix, Some((prefix, 64)));
    lab.tick(now + 100);
    lab.tick(now + 1100);
    lab.clear();
}

fn subnet(n: u16) -> Ipv6Addr {
    Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0)
}

fn address(prefix: Ipv6Addr, host: u64) -> Ipv6Addr {
    Ipv6Addr::from_bits(prefix.to_bits() | u128::from(host))
}

fn is_data_to(packet: &PacketBuf, dst: Ipv6Addr) -> bool {
    let b = packet.bytes();
    word(b, 12) == Some(V6) && b.get(20) == Some(&UDP) && ip6(b, 38) == Some(dst)
}

fn assert_advertisements(lab: &mut Lab, active: Option<Ipv6Addr>, prefixes: &[Ipv6Addr]) {
    lab.clear();
    lab.rx(
        1,
        frame(
            link_local(HOST).into(),
            ROUTERS.into(),
            ICMP6,
            255,
            &[133, 0, 0, 0, 0, 0, 0, 0],
        )
        .unwrap(),
    );
    let packet = lab.nics[1]
        .tx
        .iter()
        .find(|p| {
            let b = p.bytes();
            word(b, 12) == Some(V6) && b.get(20) == Some(&ICMP6) && b.get(54) == Some(&134)
        })
        .expect("solicited LAN advertisement");
    inspect(packet);
    assert!(packet.bytes().len() <= 1280 + 14);
    let mut options = &packet.bytes()[70..];
    let mut advertised = BTreeMap::new();
    while !options.is_empty() {
        let size = usize::from(options[1]) * 8;
        assert_ne!(size, 0);
        let (opt, rest) = options.split_at(size);
        if opt[0] == 3 {
            assert_eq!(&opt[..4], &[3, 4, 64, 0xc0]);
            let old = advertised.insert(
                ip6(opt, 16).unwrap(),
                (long(opt, 4).unwrap(), long(opt, 8).unwrap()),
            );
            assert!(old.is_none(), "duplicate prefix option");
        }
        options = rest;
    }
    assert_eq!(advertised.len(), prefixes.len());
    for prefix in prefixes {
        let &(valid, preferred) = advertised.get(prefix).expect("missing prefix option");
        if Some(*prefix) == active {
            assert!(valid > 0 && valid <= 86_400 && preferred <= valid);
        } else {
            assert_eq!((valid, preferred), (0, 0));
        }
    }
}

#[test]
fn dhcp6_ia_na_must_not_install_the_configured_lan_prefix_on_wan() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        request_na: true,
        ..config()
    });
    let current = subnet(10);
    let wan_na = H6;
    let old_peer = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x99);
    first_prefix(&mut lab, current, 2, Some(W6));
    lab.tick(3100);
    let renew = control6(&mut lab, 5);
    receive6(
        &mut lab,
        &dhcp_reply(7, &renew.bytes()[63..66], current, 1000, Some(wan_na)),
    );
    lab.tick(3200);
    lab.tick(4200);
    let wan_addr = lab.r.port(0).unwrap().global.ready().unwrap();
    lab.clear();
    assert!(prefix6(old_peer, lab.r.cfg.prefix.unwrap().0, 56));
    lab.rx(
        1,
        udp(
            address(current, 80).into(),
            old_peer.into(),
            4000,
            2049,
            b"private",
        )
        .unwrap(),
    );
    // Answer the router's real WAN neighbor solicitation for the former LAN host.
    lab.rx(0, ns(old_peer, wan_addr, GATE));
    assert!(
        !lab.nics[0].tx.iter().any(|p| is_data_to(p, old_peer)),
        "configured LAN destination was transmitted on the WAN after IA_NA"
    );
}

#[test]
fn slaac_must_not_install_a_retired_lan_prefix_on_wan() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    let old = subnet(10);
    let current = subnet(11);
    first_prefix(&mut lab, old, 2, None);
    renew_prefix(&mut lab, 3100, current, 1000);
    assert!(lab.r.internal6(address(old, 1)));
    let mut ra = [0u8; 48];
    ra[0] = 134;
    set16(&mut ra, 6, 1800).unwrap();
    put(&mut ra, 16, &[3, 4, 64, 0xc0]).unwrap();
    set32(&mut ra, 20, 7200).unwrap();
    set32(&mut ra, 24, 3600).unwrap();
    put(&mut ra, 32, &old.octets()).unwrap();
    lab.rx(
        0,
        frame(link_local(GATE).into(), NODES.into(), ICMP6, 255, &ra).unwrap(),
    );
    lab.tick(4300);
    lab.tick(5300);
    let wan_addr = lab.r.port(0).unwrap().global.ready().unwrap();
    lab.clear();
    let old_peer = address(old, 0x99);
    lab.rx(
        1,
        udp(
            address(current, 80).into(),
            old_peer.into(),
            4000,
            2049,
            b"private",
        )
        .unwrap(),
    );
    lab.rx(0, ns(old_peer, wan_addr, GATE));
    assert!(
        !lab.nics[0].tx.iter().any(|p| is_data_to(p, old_peer)),
        "retired LAN destination was transmitted on the WAN after SLAAC"
    );
}

#[test]
fn repeated_renumbering_must_not_forget_a_still_retired_lan() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    let old = subnet(10);
    let middle = subnet(11);
    let current = subnet(12);
    first_prefix(&mut lab, old, 2, None);
    renew_prefix(&mut lab, 3100, middle, 2);
    renew_prefix(&mut lab, 5100, current, 1000);
    lab.rx(0, ns(link_local(GATE), W6, GATE));
    lab.clear();
    let old_peer = address(old, 0x99);
    lab.rx(
        1,
        udp(
            address(current, 80).into(),
            old_peer.into(),
            4000,
            2049,
            b"private",
        )
        .unwrap(),
    );
    assert!(
        !lab.nics[0].tx.iter().any(|p| is_data_to(p, old_peer)),
        "the first retired LAN destination escaped after two renumberings"
    );
}

#[test]
fn repeated_renumbering_must_not_accept_a_wan_source_in_an_old_lan() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    let old = subnet(10);
    let middle = subnet(11);
    let current = subnet(12);
    first_prefix(&mut lab, old, 2, None);
    renew_prefix(&mut lab, 3100, middle, 2);
    renew_prefix(&mut lab, 5100, current, 1000);
    let current_host = address(current, 80);
    let old_peer = address(old, 0x99);
    lab.rx(1, ns(current_host, address(current, 1), HOST));
    lab.clear();
    assert_eq!(
        lab.command(
            EPOCH + 1,
            &std::format!("ADD_PORT_FWD UDP 4500 {current_host} 4500")
        ),
        b"OK\n"
    );
    lab.rx(
        0,
        udp(old_peer.into(), current_host.into(), 4000, 4500, b"forged").unwrap(),
    );
    assert!(
        !lab.nics[1].tx.iter().any(|p| is_data_to(p, current_host)),
        "the WAN spoke in the first retired LAN's name through an allowed service"
    );
}

#[test]
fn retirement_must_cover_the_lifetime_last_advertised_to_lan_hosts() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    let old = subnet(10);
    let current = subnet(11);
    let old_valid_until = first_prefix(&mut lab, old, 2, None);
    renew_prefix(&mut lab, 3100, current, 60_000);
    let after_two_hours = 3100 + 7_200_000 + 100;
    assert!(after_two_hours < old_valid_until);
    lab.tick(after_two_hours);
    lab.rx(0, ns(link_local(GATE), W6, GATE));
    lab.clear();
    let old_peer = address(old, 0x99);
    lab.rx(
        1,
        udp(
            address(current, 80).into(),
            old_peer.into(),
            4000,
            2049,
            b"private",
        )
        .unwrap(),
    );
    assert!(
        !lab.nics[0].tx.iter().any(|p| is_data_to(p, old_peer)),
        "a prefix advertised for a day lost its discard route after two hours"
    );
}

#[test]
fn full_history_keeps_the_lease_until_withdrawal_and_reuses_only_expired_prefixes() {
    for fallback in [None, config().prefix] {
        let cfg = Config {
            dhcp6: true,
            request_na: true,
            prefix: fallback,
            ..config()
        };
        let mut lab = Lab {
            r: RouterEngine::new(),
            nics: [WAN, LAN].map(|mac| {
                let mut nic = MockNic::new(mac);
                nic.mtu = 1280;
                nic
            }),
        };
        lab.r.start(cfg, &lab.nics, 0).unwrap();
        lab.tick(0);
        let fallback_net =
            fallback.map(|(a, _)| Ipv6Addr::from_bits(a.to_bits() & (u128::MAX << 64)));
        let mut used: Vec<Ipv6Addr> = fallback_net.into_iter().collect();
        let dynamic_count = MAX_LAN_PREFIXES - used.len();
        let mut reusable_at = 0;
        for n in 0..dynamic_count {
            let prefix = subnet(100 + n as u16);
            if n == 0 {
                first_prefix(&mut lab, prefix, 2, Some(W6));
            } else {
                let now = lab.r.now + 900;
                renew_prefix(&mut lab, now, prefix, 2);
                if n == 1 {
                    reusable_at = now + 86_400_000;
                }
            }
            used.push(prefix);
        }
        let current = *used.last().unwrap();
        assert_eq!(used.len(), MAX_LAN_PREFIXES);
        assert_advertisements(&mut lab, Some(current), &used);

        // A complete DHCP reply with a fresh /64 and WAN address must leave
        // the valid lease, address and forwarding state intact at capacity.
        lab.rx(0, ns(link_local(GATE), W6, GATE));
        lab.rx(
            1,
            udp(address(current, 80).into(), R6.into(), 4000, 2049, b"live").unwrap(),
        );
        assert!(lab.nics[0].tx.iter().any(|p| is_data_to(p, R6)));
        let old_valid = lab.r.valid;
        let old_preferred = lab.r.preferred;
        let old_na = lab.r.clients.na;
        let old_flows = lab.r.active_flows();
        let next = subnet(200);
        lab.clear();
        let renew_at = lab.r.now + 900;
        lab.tick(renew_at);
        let renew = control6(&mut lab, 5);
        receive6(
            &mut lab,
            &dhcp_reply(
                7,
                &renew.bytes()[63..66],
                next,
                1000,
                Some(address(subnet(201), 2)),
            ),
        );
        assert_eq!(lab.r.prefix, Some((current, 64)));
        assert_eq!((lab.r.preferred, lab.r.valid), (old_preferred, old_valid));
        assert_eq!(lab.r.clients.na, old_na);
        assert_eq!(lab.r.port(0).unwrap().global.ready(), Some(W6));
        assert_eq!(lab.r.active_flows(), old_flows);
        assert!(used.iter().all(|a| lab.r.internal6(*a)));
        assert!(!lab.r.can_delegate(Some((next, 64))));

        // Renewing the current prefix needs no free slot. Give it a short
        // final lease so expiry has to withdraw it while history is full.
        receive6(
            &mut lab,
            &dhcp_reply_lifetimes(7, &renew.bytes()[63..66], current, 1, None, (4, 4)),
        );
        assert_eq!(lab.r.valid, renew_at + 4000);
        lab.tick(renew_at + 4000);
        assert_eq!(lab.r.prefix, fallback);
        assert_eq!(
            lab.r.port(1).unwrap().global.assigned(),
            fallback_net.map(|a| address(a, 1))
        );
        assert!(used.iter().all(|a| lab.r.internal6(*a)));
        assert!(!lab.r.can_delegate(Some((next, 64))));
        lab.tick(renew_at + 5000);
        assert_advertisements(&mut lab, fallback_net, &used);

        // The oldest dynamic /64 is still protected a millisecond before
        // its advertised-lifetime bound. At the bound, its slot is reusable.
        lab.clear();
        lab.tick(reusable_at - 1);
        let solicit = control6(&mut lab, 1);
        assert!(lab.r.internal6(subnet(100)));
        assert!(!lab.r.can_delegate(Some((next, 64))));
        lab.tick(reusable_at);
        assert!(!lab.r.internal6(subnet(100)));
        receive6(
            &mut lab,
            &dhcp_reply(2, &solicit.bytes()[63..66], next, 1000, None),
        );
        let request = control6(&mut lab, 3);
        receive6(
            &mut lab,
            &dhcp_reply(7, &request.bytes()[63..66], next, 1000, None),
        );
        assert_eq!(lab.r.prefix, Some((next, 64)));
        used.retain(|a| *a != subnet(100));
        used.push(next);
        assert!(used.iter().all(|a| lab.r.internal6(*a)));
        lab.tick(reusable_at + 100);
        lab.tick(reusable_at + 1100);
        assert_advertisements(&mut lab, Some(next), &used);
    }
}

#[test]
fn delegation_discards_wan_packets_waiting_for_neighbor_resolution() {
    let mut lab = Lab::start(Config {
        dhcp6: true,
        prefix: None,
        ..config()
    });
    let old = subnet(10);
    let next = subnet(11);
    let peer = address(next, 0x99);
    first_prefix(&mut lab, old, 2, None);
    lab.rx(
        1,
        udp(address(old, 80).into(), peer.into(), 4000, 2049, b"private").unwrap(),
    );
    assert!(!lab.nics[0].tx.iter().any(|p| is_data_to(p, peer)));
    assert!(lab.nics[0].tx.iter().any(|p| {
        let b = p.bytes();
        word(b, 12) == Some(V6)
            && b.get(20) == Some(&ICMP6)
            && b.get(54) == Some(&135)
            && ip6(b, 62) == Some(link_local(GATE))
    }));
    renew_prefix(&mut lab, 3100, next, 1000);
    // This real neighbor answer would release the packet routed before the
    // delegation unless changing the prefix discarded the WAN hold queue.
    lab.rx(0, ns(link_local(GATE), W6, GATE));
    assert!(
        !lab.nics[0].tx.iter().any(|p| is_data_to(p, peer)),
        "a queued packet escaped after its destination became internal"
    );
}
