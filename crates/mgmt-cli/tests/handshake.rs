//! The real CLI against the real engine over a loopback socket, wrapped in
//! the Ethernet, IPv4 and UDP headers a LAN host would add.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use router::{Config, MANAGEMENT_PORT, Mac, NicDriver, PacketBuf, RouterEngine};
use std::collections::VecDeque;
use std::io::Read;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const WAN: Mac = [2, 0, 0, 0, 0, 1];
const LAN: Mac = [2, 0, 0, 0, 0, 2];
const HOST: Mac = [2, 0, 0, 0, 0, 4];
const PSK: [u8; 32] = [42; 32];

struct Nic {
    mac: Mac,
    rx: VecDeque<PacketBuf>,
    tx: VecDeque<PacketBuf>,
}

impl NicDriver for Nic {
    fn mac_addr(&self) -> Mac {
        self.mac
    }
    fn link_up(&self) -> bool {
        true
    }
    fn mtu(&self) -> u16 {
        1500
    }
    fn reclaim_tx(&mut self) {}
    fn try_rx(&mut self) -> Option<PacketBuf> {
        self.rx.pop_front()
    }
    fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        self.tx.push_back(pkt);
        Ok(())
    }
}

/// A datagram from 192.168.100.80 to the router's management port.
fn wrap(payload: &[u8]) -> PacketBuf {
    let mut f = vec![0u8; 42 + payload.len()];
    f[..6].copy_from_slice(&LAN);
    f[6..12].copy_from_slice(&HOST);
    f[12..14].copy_from_slice(&[8, 0]);
    let ip = &mut f[14..34];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(28 + payload.len() as u16).to_be_bytes());
    ip[6] = 0x40;
    ip[8..10].copy_from_slice(&[64, 17]);
    ip[12..20].copy_from_slice(&[192, 168, 100, 80, 192, 168, 100, 1]);
    let mut sum = ip
        .chunks(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum::<u32>();
    sum = (sum >> 16) + (sum & 0xffff);
    ip[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    // The UDP checksum is optional over IPv4.
    f[34..36].copy_from_slice(&40000u16.to_be_bytes());
    f[36..38].copy_from_slice(&MANAGEMENT_PORT.to_be_bytes());
    f[38..40].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    f[42..].copy_from_slice(payload);
    PacketBuf::from_bytes(&f).unwrap()
}

struct Router {
    engine: Box<RouterEngine<64>>,
    nics: [Nic; 2],
    booted: Instant,
}

impl Router {
    fn new() -> Self {
        let nics = [WAN, LAN].map(|mac| Nic {
            mac,
            rx: VecDeque::new(),
            tx: VecDeque::new(),
        });
        let cfg = Config {
            key: Some(PSK),
            boot_salt: [7; 16],
            seed: [9; 32],
            epoch: 3,
            dhcp4: false,
            dhcp6: false,
            ..Config::default()
        };
        let mut engine: Box<RouterEngine<64>> = Box::default();
        engine.start(cfg, &nics, 0).unwrap();
        Self {
            engine,
            nics,
            booted: Instant::now(),
        }
    }

    /// One datagram in, and the router's answer to it if there is one.
    fn ask(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        self.nics[1].rx.push_back(wrap(datagram));
        let now = self.booted.elapsed().as_millis() as u64;
        self.engine.poll_step(&mut self.nics, now);
        let answer = self.nics[1].tx.drain(..).rfind(|f| {
            f.bytes()[..6] == HOST && f.bytes()[34..36] == MANAGEMENT_PORT.to_be_bytes()
        })?;
        Some(answer.bytes()[42..].to_vec())
    }
}

fn key_file() -> PathBuf {
    use std::os::unix::fs::OpenOptionsExt;
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("tinyrouter-cli-{}-{n}.key", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let mut options = std::fs::OpenOptions::new();
    let mut file = options
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    std::io::Write::write_all(&mut file, &PSK).unwrap();
    path
}

/// Runs the CLI with one command and relays between it and the router,
/// losing the answers numbered in `lose`. Returns whether the CLI succeeded,
/// what it printed and every datagram it sent.
fn run(router: &mut Router, command: &str, lose: &[usize]) -> (bool, String, Vec<Vec<u8>>) {
    let bridge = UdpSocket::bind("127.0.0.1:0").unwrap();
    bridge
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let key = key_file();
    let mut cli = Command::new(env!("CARGO_BIN_EXE_mgmt-cli"))
        .arg(&key)
        .arg(bridge.local_addr().unwrap().to_string())
        .args(command.split(' '))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (mut sent, mut answers) = (Vec::new(), 0);
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = cli.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < deadline, "the CLI did not finish");
        let mut buf = [0; 2048];
        let Ok((n, peer)) = bridge.recv_from(&mut buf) else {
            continue;
        };
        sent.push(buf[..n].to_vec());
        if let Some(answer) = router.ask(&buf[..n]) {
            if !lose.contains(&answers) {
                bridge.send_to(b"stray", peer).unwrap();
                bridge.send_to(&answer, peer).unwrap();
            }
            answers += 1;
        }
    };
    let mut printed = String::new();
    cli.stdout
        .take()
        .unwrap()
        .read_to_string(&mut printed)
        .unwrap();
    std::fs::remove_file(key).unwrap();
    (status.success(), printed, sent)
}

#[test]
fn a_command_takes_a_quote_a_claim_and_a_grant_and_replays_reserve_nothing() {
    let mut router = Router::new();
    let add = "ADD_PORT_FWD TCP 443 192.168.100.80 8443";
    let (ok, printed, sent) = run(&mut router, add, &[]);
    assert!(ok && printed == "OK\n", "{printed}");
    assert_eq!(sent.len(), 3);
    let (hello, claim, command) = (&sent[0], &sent[1], &sent[2]);
    assert_eq!((hello[0], claim[0], command[0]), (2, 2, 1));
    // Everything that run sent, replayed at length: the HELLO is quoted
    // again, the claim and the command are dead.
    for _ in 0..500 {
        assert!(router.ask(hello).is_some_and(|quote| quote[0] == 2));
        assert_eq!(router.ask(claim), None);
        assert_eq!(router.ask(command), None);
    }
    // The next run is served at once, and the command ran exactly once.
    let begun = Instant::now();
    let (ok, printed, _) = run(&mut router, "SHOW_TABLES rules", &[]);
    assert!(
        ok && printed == "TCP 443 192.168.100.80 8443\n",
        "{printed}"
    );
    assert!(begun.elapsed() < Duration::from_millis(900));
}

#[test]
fn the_cli_starts_over_when_a_quote_or_a_grant_is_lost() {
    let mut router = Router::new();
    // The first quote and, on the second attempt, the grant.
    let (ok, printed, sent) = run(&mut router, "STATS", &[0, 2]);
    assert!(ok && printed.starts_with("nat44=0 fw6=0"), "{printed}");
    let kinds: Vec<u8> = sent.iter().map(|d| d[0]).collect();
    assert_eq!(kinds, [2, 2, 2, 2, 2, 1]);
}
