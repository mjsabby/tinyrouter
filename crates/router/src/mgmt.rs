//! LAN-only, authenticated control messages. Version and sequence are AAD.
use core::fmt::{self, Write};
use core::net::IpAddr;

use crate::crypto;
use crate::engine::RouterEngine;
use crate::flow::{FIRST_DYNAMIC, Rule};
use crate::packet::{TCP, UDP, put, read};

pub const MAX_TEXT: usize = 1200;
pub const MAX_MESSAGE: usize = MAX_TEXT + 25;
/// A nonce is good for four seconds from its grant. The issue times of
/// the latest 256 are kept, and an older one is refused whatever its age.
const GRANT_TTL: u64 = 4000;
const VERSION: u8 = 1;
const HELLO: u8 = 2;
const HELLO_LEN: usize = 41;

#[derive(Clone, Copy)]
pub enum Direction {
    Request,
    Response,
}

fn iv(domain: u8, nonce: u64) -> [u8; 12] {
    let [a, b, c, d, e, f, g, h] = nonce.to_le_bytes();
    [domain, 0, 0, 0, a, b, c, d, e, f, g, h]
}

fn matches_tag(correct: [u8; 16], tag: [u8; 16]) -> bool {
    let mut diff = 0;
    for (a, b) in correct.into_iter().zip(tag) {
        diff |= core::hint::black_box(a ^ b);
    }
    diff == 0
}

// The handshake authenticates public metadata only; it cannot run commands.
// The router reserves the sequence, not a crash-prone CLI file. It takes
// two exchanges, because a HELLO says nothing about when it was made and
// can be replayed for ever: its answer is a quote of the issue counter,
// which costs the router nothing, and a nonce is granted only to a claim
// that names the counter's present value. Granting moves the counter, so a
// claim is good once and a replay of anything reserves nothing.

/// From the CLI: tagged over its own 25 bytes.
fn ask(key: &[u8; 32], nonce: u64, challenge: &[u8; 16]) -> [u8; HELLO_LEN] {
    let mut msg = [0; HELLO_LEN];
    msg[0] = HELLO;
    msg[1..9].copy_from_slice(&nonce.to_le_bytes());
    msg[9..25].copy_from_slice(challenge);
    let tag = crypto::tag(key, &iv(2, nonce), &msg[..25], &[]);
    msg[25..].copy_from_slice(&tag);
    msg
}

/// From the router: tagged together with the challenge it answers.
fn answer(
    key: &[u8; 32],
    domain: u8,
    nonce: u64,
    salt: &[u8; 16],
    challenge: &[u8; 16],
) -> [u8; HELLO_LEN] {
    let mut msg = [0; HELLO_LEN];
    msg[0] = HELLO;
    msg[1..9].copy_from_slice(&nonce.to_le_bytes());
    msg[9..25].copy_from_slice(salt);
    msg[25..].copy_from_slice(challenge);
    let tag = crypto::tag(key, &iv(domain, nonce), &msg, &[]);
    msg[25..].copy_from_slice(&tag);
    msg
}

pub fn hello(psk: &[u8; 32], challenge: &[u8; 16]) -> [u8; HELLO_LEN] {
    ask(&crypto::subkey(psk, challenge), u64::MAX, challenge)
}

/// Every quote of one counter value says the same thing under the session
/// key, whoever asks, so each challenge gets a key of its own: no two
/// different messages ever share a one-time authenticator key.
pub(crate) fn quote(
    key: &[u8; 32],
    issued: u64,
    salt: &[u8; 16],
    challenge: &[u8; 16],
) -> [u8; HELLO_LEN] {
    answer(&crypto::subkey(key, challenge), 4, issued, salt, challenge)
}

/// The claim that answers a genuine quote, or None for anything else.
pub fn claim(psk: &[u8; 32], challenge: &[u8; 16], reply: &[u8]) -> Option<[u8; HELLO_LEN]> {
    if reply.len() != HELLO_LEN || reply.first() != Some(&HELLO) {
        return None;
    }
    let issued = u64::from_le_bytes(read(reply, 1)?);
    if issued == u64::MAX {
        return None;
    }
    let salt = read(reply, 9)?;
    let key = crypto::subkey(psk, &salt);
    let expected = quote(&key, issued, &salt, challenge);
    matches_tag(read(&expected, 25)?, read(reply, 25)?)
        .then(|| ask(&crypto::subkey(&key, challenge), issued, challenge))
}

fn grant(key: &[u8; 32], nonce: u64, salt: &[u8; 16], challenge: &[u8; 16]) -> [u8; HELLO_LEN] {
    answer(key, 3, nonce, salt, challenge)
}

pub fn session(psk: &[u8; 32], challenge: &[u8; 16], reply: &[u8]) -> Option<([u8; 32], u64)> {
    if reply.len() != HELLO_LEN || reply.first() != Some(&HELLO) {
        return None;
    }
    let nonce = u64::from_le_bytes(read(reply, 1)?);
    if nonce == u64::MAX || nonce as u32 == 0 {
        return None;
    }
    let salt = read(reply, 9)?;
    let key = crypto::subkey(psk, &salt);
    let expected = grant(&key, nonce, &salt, challenge);
    matches_tag(read(&expected, 25)?, read(reply, 25)?).then_some((key, nonce))
}

pub fn seal(
    key: &[u8; 32],
    direction: Direction,
    nonce: u64,
    text: &[u8],
    buf: &mut [u8],
) -> Option<usize> {
    if text.len() > MAX_TEXT {
        return None;
    }
    let (header, body) = buf.split_at_mut_checked(9)?;
    put(header, 0, &[VERSION])?;
    put(header, 1, &nonce.to_le_bytes())?;
    let (ciphertext, tag) = body.split_at_mut_checked(text.len())?;
    ciphertext.copy_from_slice(text);
    let nonce = iv(direction as u8, nonce);
    crypto::crypt(key, &nonce, ciphertext);
    put(tag, 0, &crypto::tag(key, &nonce, header, ciphertext))?;
    text.len().checked_add(25)
}

pub fn open<'a>(
    key: &[u8; 32],
    direction: Direction,
    msg: &'a mut [u8],
) -> Option<(u64, &'a [u8])> {
    if msg.first() != Some(&VERSION) || msg.len() > MAX_MESSAGE {
        return None;
    }
    let (header, body) = msg.split_at_mut_checked(9)?;
    let seq = u64::from_le_bytes(read(header, 1)?);
    let nonce = iv(direction as u8, seq);
    let (ciphertext, tag) = body.split_at_mut_checked(body.len().checked_sub(16)?)?;
    let correct = crypto::tag(key, &nonce, header, ciphertext);
    if !matches_tag(correct, read(tag, 0)?) {
        return None;
    }
    crypto::crypt(key, &nonce, ciphertext);
    Some((seq, ciphertext))
}

struct Text<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        put(self.buf, self.len, s.as_bytes()).ok_or(fmt::Error)?;
        self.len = self.len.checked_add(s.len()).ok_or(fmt::Error)?;
        Ok(())
    }
}

impl<const N: usize> RouterEngine<N> {
    pub(crate) fn management(&mut self, data: &[u8], out: &mut [u8]) -> Option<usize> {
        let psk = self.cfg.key?;
        let key = crypto::subkey(&psk, &self.cfg.boot_salt);
        if data.first() == Some(&HELLO) {
            if data.len() != HELLO_LEN {
                return None;
            }
            let named = u64::from_le_bytes(read(data, 1)?);
            let challenge = read(data, 9)?;
            let sent = read(data, 25)?;
            let salt = self.cfg.boot_salt;
            let reply = if named == u64::MAX {
                let expected = hello(&psk, &challenge);
                if !matches_tag(read(&expected, 25)?, sent) {
                    return None;
                }
                quote(&key, self.issued, &salt, &challenge)
            } else {
                // Only the claim that names the present value: granting
                // moves it, and with it every copy of this claim lapses.
                if named != self.issued {
                    return None;
                }
                let expected = ask(&crypto::subkey(&key, &challenge), named, &challenge);
                if !matches_tag(read(&expected, 25)?, sent) {
                    return None;
                }
                let nonce = self.issued.checked_add(1)?;
                if nonce == u64::MAX || nonce >> 32 != u64::from(self.cfg.epoch) {
                    return None;
                }
                self.issued = nonce;
                *self.grants.get_mut(nonce as u8 as usize)? = self.now;
                grant(&key, nonce, &salt, &challenge)
            };
            put(out, 0, &reply)?;
            return Some(HELLO_LEN);
        }
        let mut msg = [0; MAX_MESSAGE];
        put(&mut msg, 0, data)?;
        let (seq, plain) = open(&key, Direction::Request, msg.get_mut(..data.len())?)?;
        // A grant is good once, in order, and only for a short while: a
        // command withheld on the way cannot be delivered at a later date.
        if seq <= self.last_nonce
            || seq > self.issued
            || self.issued.wrapping_sub(seq) >= 256
            || self
                .now
                .saturating_sub(*self.grants.get(seq as u8 as usize)?)
                > GRANT_TTL
        {
            return None;
        }
        self.last_nonce = seq;
        let command = core::str::from_utf8(plain).ok()?;
        let mut reply = [0; MAX_TEXT];
        let len = self.command(command, false, &mut reply);
        seal(&key, Direction::Response, seq, reply.get(..len)?, out)
    }

    /// Physical console intentionally does not expose the rule editor or key.
    pub fn serial(&mut self, command: &str, out: &mut [u8]) -> usize {
        self.command(command, true, out)
    }

    fn command(&mut self, input: &str, serial: bool, out: &mut [u8]) -> usize {
        let mut text = Text { buf: out, len: 0 };
        let mut words = input.split_ascii_whitespace();
        let mut cmd = words.next().unwrap_or("");
        if !serial {
            cmd = match cmd {
                "PING" => "if",
                "STATS" => "stats",
                "REBOOT" => "reboot",
                "SHOW_TABLES" => match words.next() {
                    Some(t @ ("routes" | "ndp" | "arp" | "flows" | "rules" | "perf")) => t,
                    None => "flows",
                    _ => "",
                },
                "ADD_PORT_FWD" | "DEL_PORT_FWD" => {
                    let ok = self.edit_rule(cmd == "ADD_PORT_FWD", words).is_some();
                    let _ = text.write_str(if ok { "OK\n" } else { "ERR rule\n" });
                    return text.len;
                }
                _ => "",
            };
        }
        let offset = match words.next() {
            Some(n) if matches!(cmd, "arp" | "ndp" | "rules") => n.parse::<usize>().ok(),
            Some(_) => None,
            None => Some(0),
        };
        let result = match (offset, words.next()) {
            (Some(skip), None) => self.report(cmd, skip, &mut text),
            _ => Err(fmt::Error),
        };
        if result.is_err() {
            text.len = 0;
            let _ = text.write_str("ERR command\n");
        }
        text.len
    }

    fn edit_rule<'a>(&mut self, add: bool, mut words: impl Iterator<Item = &'a str>) -> Option<()> {
        let proto = match words.next()? {
            "TCP" => TCP,
            "UDP" => UDP,
            _ => return None,
        };
        let public = words.next()?.parse::<u16>().ok()?;
        let lan = words.next()?.parse::<IpAddr>().ok()?;
        let port = words.next()?.parse::<u16>().ok()?;
        if words.next().is_some()
            || port == 0
            || public == 0
            || (lan.is_ipv4() && (public >= FIRST_DYNAMIC || matches!(public, 67 | 68)))
            || (lan.is_ipv6()
                && (public != port || matches!(lan, IpAddr::V6(a) if a.is_unicast_link_local())))
        {
            return None;
        }
        let rule = Rule {
            proto,
            public,
            lan,
            port,
        };
        if add {
            if !self.lan_host(lan)
                || self.rules.iter().flatten().any(|r| {
                    r.proto == proto
                        && ((r.lan.is_ipv4() && lan.is_ipv4() && r.public == public)
                            || (r.lan == lan && r.port == port))
                })
            {
                return None;
            }
            *self.rules.iter_mut().find(|r| r.is_none())? = Some(rule);
        } else {
            *self.rules.iter_mut().find(|r| **r == Some(rule))? = None;
        }
        if lan.is_ipv4() {
            self.nat.remove_rule(rule, self.now);
        } else {
            self.fw.remove_rule(rule, self.now);
        }
        Some(())
    }

    fn report(&mut self, cmd: &str, skip: usize, out: &mut impl Write) -> fmt::Result {
        match cmd {
            "if" => {
                writeln!(
                    out,
                    "uptime_ms={} epoch={} prefix={:?}",
                    self.now.saturating_sub(self.started),
                    self.cfg.epoch,
                    self.prefix
                )?;
                for (i, p) in self.links().iter().enumerate() {
                    writeln!(
                        out,
                        "{i} up={} mac={:02x?} v4={:?} link={:?} v6={:?}",
                        p.up,
                        p.mac,
                        p.v4,
                        p.link.ready(),
                        p.global.ready()
                    )?;
                }
            }
            "stats" | "flows" => {
                let (nat, fw) = self.active_flows();
                writeln!(
                    out,
                    "nat44={nat} fw6={fw} local_tcp_dropped={}",
                    self.stats.local_tcp_dropped
                )?;
                for (i, s) in self.stats.ports.iter().take(self.links().len()).enumerate() {
                    writeln!(out, "{i} rx={} tx={} drops={}", s.rx, s.tx, s.drops)?;
                }
            }
            "perf" => {
                writeln!(
                    out,
                    "uptime_ms={} nat44_new={} nat44_expired={} fw6_new={} fw6_expired={}",
                    self.now.saturating_sub(self.started),
                    self.nat.admissions,
                    self.nat.expirations,
                    self.fw.admissions,
                    self.fw.expirations,
                )?;
                for (i, s) in self.stats.ports.iter().take(self.links().len()).enumerate() {
                    writeln!(
                        out,
                        "{i} rx={} rx_bursts={} rx_full={} rx_db={} tx={} tx_db={} tx_low={} tx_drops={} drops={}",
                        s.rx,
                        s.rx_bursts,
                        s.rx_full,
                        s.rx_db,
                        s.tx,
                        s.tx_db,
                        s.tx_low,
                        s.tx_drops,
                        s.drops
                    )?;
                }
            }
            "rules" => {
                for rule in self.rules.iter().flatten().skip(skip).take(10) {
                    let proto = if rule.proto == TCP { "TCP" } else { "UDP" };
                    writeln!(out, "{proto} {} {} {}", rule.public, rule.lan, rule.port)?;
                }
            }
            "routes" => {
                writeln!(out, "0.0.0.0/0 via {:?}\n::/0 via {:?}", self.gw4, self.gw6)?;
                for (i, p) in self.links().iter().enumerate() {
                    if let Some((a, l)) = p.v4 {
                        writeln!(out, "{i} {a}/{l} direct")?;
                    }
                    if let Some(a) = p.global.ready() {
                        writeln!(out, "{i} {a}/64 direct")?;
                    }
                }
            }
            "arp" | "ndp" => {
                let entries = self
                    .links()
                    .iter()
                    .enumerate()
                    .flat_map(|(i, p)| p.cache.entries.iter().flatten().map(move |e| (i, e)))
                    .filter(|(_, e)| e.ip.is_ipv6() == (cmd == "ndp"));
                for (i, e) in entries.skip(skip).take(10) {
                    writeln!(out, "{i} {} {:02x?} {:?}", e.ip, e.mac, e.state)?;
                }
            }
            "reboot" => {
                self.reboot = true;
                out.write_str("rebooting\n")?;
            }
            _ => return Err(fmt::Error),
        }
        Ok(())
    }
}
