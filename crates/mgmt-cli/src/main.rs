#![forbid(unsafe_code)]

use router::MANAGEMENT_PORT;
use router::mgmt::{Direction, MAX_MESSAGE, MAX_TEXT, claim, hello, open, seal, session};
use std::env;
use std::error::Error;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

fn address(addr: &str) -> Result<SocketAddr> {
    if let Ok(dst) = addr.parse::<SocketAddr>() {
        return Ok(dst);
    }
    if let Some((ip, zone)) = addr.rsplit_once('%') {
        let index = if let Ok(i) = zone.parse::<u32>() {
            i
        } else {
            if zone.is_empty()
                || zone.len() > 15
                || !zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
                || matches!(zone, "." | "..")
            {
                return Err("invalid interface name".into());
            }
            fs::read_to_string(format!("/sys/class/net/{zone}/ifindex"))?
                .trim()
                .parse()?
        };
        return Ok(SocketAddrV6::new(ip.parse()?, MANAGEMENT_PORT, 0, index).into());
    }
    Ok(SocketAddr::new(addr.parse::<IpAddr>()?, MANAGEMENT_PORT))
}

fn receive<T>(
    socket: &UdpSocket,
    wait: Duration,
    parse: impl Fn(&mut [u8]) -> Option<T>,
) -> Result<T> {
    let begin = Instant::now();
    let mut buf = [0; MAX_MESSAGE + 1];
    loop {
        let timeout = wait
            .checked_sub(begin.elapsed())
            .filter(|left| !left.is_zero())
            .ok_or("no authenticated reply")?;
        socket.set_read_timeout(Some(timeout))?;
        let n = socket.recv(&mut buf)?;
        if let Some(verified) = parse(buf.get_mut(..n).ok_or("reply too large")?) {
            return Ok(verified);
        }
    }
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let usage = "usage: mgmt-cli KEYFILE IP[:PORT] COMMAND [ARG ...]";
    let path = args.next().ok_or(usage)?;
    let dst = address(&args.next().ok_or(usage)?)?;
    let cmd = args.collect::<Vec<_>>().join(" ");
    if cmd.is_empty() || cmd.len() > MAX_TEXT {
        return Err(usage.into());
    }
    let mut file = File::open(path)?;
    let meta = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("PSK must be private (0600)".into());
        }
    }
    if !meta.is_file() || meta.len() != 32 {
        return Err("PSK must be 32 raw bytes".into());
    }
    let mut psk = [0; 32];
    file.read_exact(&mut psk)?;
    if psk == [0; 32] {
        return Err("zero PSK refused".into());
    }
    let socket = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })?;
    socket.connect(dst)?;
    let mut challenge = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut challenge)?;
    // The router quotes its issue counter and grants the next nonce to the
    // one claim that names it. A datagram can be lost, and another CLI can
    // claim first, so ask up to three times. The request itself is sent
    // exactly once.
    let greeting = hello(&psk, &challenge);
    let wait = Duration::from_secs(1);
    let mut granted = None;
    for _ in 0..3 {
        socket.send(&greeting)?;
        let Ok(claimed) = receive(&socket, wait, |data| claim(&psk, &challenge, data)) else {
            continue;
        };
        socket.send(&claimed)?;
        if let Ok(found) = receive(&socket, wait, |data| session(&psk, &challenge, data)) {
            granted = Some(found);
            break;
        }
    }
    let (key, nonce) = granted.ok_or("no authenticated reply")?;
    let mut buf = [0; MAX_MESSAGE + 1];
    let n = seal(&key, Direction::Request, nonce, cmd.as_bytes(), &mut buf)
        .ok_or("command too long")?;
    socket.send(buf.get(..n).ok_or("bad request length")?)?;
    let body = receive(&socket, Duration::from_secs(3), |data| {
        let (seq, body) = open(&key, Direction::Response, data)?;
        (seq == nonce).then(|| body.to_vec())
    })?;
    std::io::stdout().write_all(&body)?;
    if body.starts_with(b"ERR ") {
        return Err("command rejected".into());
    }
    Ok(())
}
