"""Isolated, unprivileged Ethernet peers for two-NIC OVMF boots."""

import argparse
import ipaddress
import os
from pathlib import Path
import re
import shutil
import socket
from struct import pack, unpack
import subprocess
import tempfile
import time


TARGET = Path(os.environ.get("CARGO_TARGET_DIR", "target")).resolve()
CODE = os.environ.get("OVMF_CODE", "/usr/share/OVMF/OVMF_CODE_4M.fd")
VARS = os.environ.get("OVMF_VARS", "/usr/share/OVMF/OVMF_VARS_4M.fd")
MODELS = {"e1000": b"8086:100e", "e1000e": b"8086:10d3"}
WAN = bytes.fromhex("525400000001")
LAN = bytes.fromhex("525400000002")
GATE = bytes.fromhex("525400000003")
HOST = bytes.fromhex("525400000004")
W4, G4, R4 = "192.0.2.2", "192.0.2.1", "198.51.100.80"
L4, H4 = "192.168.100.1", "192.168.100.80"
W6, G6, R6 = "2001:db8:1::2", "fe80::1", "2001:db8:3::80"
L6, H6 = "2001:db8:2::1", "2001:db8:2::80"


def addr(ip):
    return ipaddress.ip_address(ip).packed


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return 65535 - total


def pseudo(src, dst, proto, size):
    if proto == 1:
        return b""
    return addr(src) + addr(dst) + pack("!HH", proto, size)


def packet(src, dst, proto, data, ttl):
    v6 = ":" in src
    pos = {6: 16, 17: 6, 1: 2, 58: 2}[proto]
    c = checksum(pseudo(src, dst, proto, len(data)) + data)
    data = data[:pos] + pack("!H", c or 65535) + data[pos + 2:]
    if v6:
        return (pack("!HIHBB", 0x86DD, 6 << 28, len(data), proto, ttl)
                + addr(src) + addr(dst) + data)
    ip = (pack("!HHHHBBH", 0x4500, 20 + len(data), 5, 0x4000, ttl, proto, 0)
          + addr(src) + addr(dst))
    return b"\x08\x00" + ip[:10] + pack("!H", checksum(ip)) + ip[12:] + data


class Wire:
    def __init__(self, router, peer):
        self.router, self.peer = router, peer
        self.sock, self.child = socket.socketpair()

    def send(self, frame, dst=None):
        data = (dst or self.router) + self.peer + frame
        self.sock.sendall(pack("!I", len(data)) + data)

    def ip(self, src, dst, proto, data, ttl=64):
        mac = b"\x33\x33" + addr(dst)[-4:] if dst.startswith("ff") else None
        self.send(packet(src, dst, proto, data, ttl), mac)

    def receive(self, match, timeout=4):
        deadline = time.monotonic() + timeout

        def exact(n):
            buf = b""
            while len(buf) < n:
                if time.monotonic() >= deadline:
                    raise TimeoutError("frame deadline")
                self.sock.settimeout(max(0.001, deadline - time.monotonic()))
                chunk = self.sock.recv(n - len(buf))
                if not chunk:
                    raise EOFError("QEMU disconnected")
                buf += chunk
            return buf

        while True:
            n, = unpack("!I", exact(4))
            assert 14 <= n <= 65536, n
            raw = exact(n)
            if raw[6:12] == self.router and match(raw):
                return raw

    def recv_ip(self, src, dst, proto, hops=63):
        v6 = ":" in src
        kind = b"\x86\xdd" if v6 else b"\x08\x00"
        raw = self.receive(lambda b: b[12:14] == kind and b[20 if v6 else 23] == proto)
        assert raw[:6] == self.peer
        ip = raw[14:]
        if v6:
            assert ip[7] == hops and ip[8:40] == addr(src) + addr(dst), ip.hex()
            size, = unpack("!H", ip[4:6])
            data = ip[40:40 + size]
        else:
            assert ip[8] == hops and ip[12:20] == addr(src) + addr(dst), ip.hex()
            assert checksum(ip[:20]) == 0
            size, = unpack("!H", ip[2:4])
            data = ip[20:size]
        end = 40 + size if v6 else size
        assert len(raw) == max(60, 14 + end) and not any(ip[end:]), "bad Ethernet padding"
        assert checksum(pseudo(src, dst, proto, len(data)) + data) == 0, data.hex()
        return data

    def arp(self, src, dst):
        self.send(pack("!HHHBBH", 0x806, 1, 0x800, 6, 4, 1)
                  + self.peer + addr(src) + bytes(6) + addr(dst), bytes([255]) * 6)
        reply = self.receive(lambda b: b[12:14] == b"\x08\x06")
        assert reply[20:42] == b"\0\2" + self.router + addr(dst) + self.peer + addr(src)

    def ndp(self, src, target):
        group = ipaddress.IPv6Address(int(ipaddress.IPv6Address("ff02::1:ff00:0"))
                                      | int(ipaddress.IPv6Address(target)) & 0xffffff)
        self.ip(src, str(group), 58, b"\x87" + bytes(7) + addr(target) + b"\1\1" + self.peer, 255)
        reply = self.recv_ip(target, src, 58, 255)
        assert reply[0] == 136 and reply[4] == 0xE0 and reply[26:] == self.router


def ping(lan, wan, client, uplink, remote):
    v6 = ":" in client
    proto, req, rep = (58, 128, 129) if v6 else (1, 8, 0)
    payload = b"\x00\x01tinyrouter"
    lan.ip(client, remote, proto, bytes([req, 0, 0, 0]) + b"\x01\x23" + payload)
    sent = wan.recv_ip(uplink, remote, proto)
    assert sent[0] == req and sent[6:] == payload
    assert (sent[4:6] == b"\x01\x23") == v6
    wan.ip(remote, uplink, proto, bytes([rep, 0, 0, 0]) + sent[4:])
    got = lan.recv_ip(remote, client, proto)
    assert got[0] == rep and got[4:] == b"\x01\x23" + payload


def udp(lan, wan, client, uplink, remote):
    def datagram(src, dst, body):
        return pack("!HHHH", src, dst, len(body) + 8, 0) + body

    lan.ip(client, remote, 17, datagram(31001, 5353, b"query"))
    sent = wan.recv_ip(uplink, remote, 17)
    mapped, service = unpack("!HH", sent[:4])
    assert (mapped == 31001) == (client == uplink)
    assert service == 5353 and sent[8:] == b"query"
    # Both packets enter the same queue. Only the matching peer may reply.
    wan.ip(remote, uplink, 17, datagram(5354, mapped, b"wrong peer"))
    wan.ip(remote, uplink, 17, datagram(5353, mapped, b"answer"))
    reply = lan.recv_ip(remote, client, 17)
    assert unpack("!HH", reply[:4]) == (5353, 31001) and reply[8:] == b"answer"

    # Cross a poll boundary without waiting between frames. A short packet
    # after a long one must not inherit bytes from the reused RX buffer.
    burst = [bytes([i]) * (1 if i % 2 == 0 else 1400) for i in range(33)]
    for body in burst:
        lan.ip(client, remote, 17, datagram(31001, 5353, body))
    for body in burst:
        got = wan.recv_ip(uplink, remote, 17)
        assert unpack("!HH", got[:4]) == (mapped, 5353) and got[8:] == body


def tcp(sport, dport, seq, ack, flags, data=b""):
    return pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + data


def http(lan, wan, client, uplink, remote):
    port = 31567
    lan.ip(client, remote, 6, tcp(port, 80, 100, 0, 2))
    syn = wan.recv_ip(uplink, remote, 6)
    mapped, = unpack("!H", syn[:2])
    assert (mapped == port) == (client == uplink)

    def segment(tx, rx, src, dst, new_src, new_dst, sport, dport, seq, ack, flags, data=b""):
        tx.ip(src, dst, 6, tcp(sport, dport, seq, ack, flags, data))
        received = rx.recv_ip(new_src, new_dst, 6)
        expected = tcp(mapped if tx is lan else 80, 80 if tx is lan else port, seq, ack, flags, data)
        assert received[:16] == expected[:16] and received[18:] == expected[18:]

    def up(*args):
        segment(lan, wan, client, remote, uplink, remote, port, 80, *args)

    def down(*args):
        segment(wan, lan, remote, uplink, remote, client, 80, mapped, *args)

    assert syn[13] == 2
    down(900, 101, 0x12)
    up(101, 901, 0x10)
    get = b"GET / HTTP/1.1\r\nHost: upstream.test\r\nConnection: close\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    up(101, 901, 0x18, get)
    down(901, 101 + len(get), 0x19, response)
    up(101 + len(get), 902 + len(response), 0x11)
    down(902 + len(response), 102 + len(get), 0x10)
    return mapped


def tcp_reuse(lan, wan, client, uplink, remote, mapped):
    port, service = 31567, 80

    def denied_syn(mapped):
        wan.ip(remote, uplink, 6, tcp(service, mapped, 9000, 0, 2))
        kind, protocol = (b"\x86\xdd", 20) if ":" in client else (b"\x08\x00", 23)
        try:
            lan.receive(lambda b: b[12:14] == kind and len(b) > protocol and b[protocol] == 6, 0.3)
        except TimeoutError:
            return
        raise AssertionError("WAN reopened a closed outbound TCP tuple")

    def establish(isn):
        lan.ip(client, remote, 6, tcp(port, service, isn, 0, 2))
        sent = wan.recv_ip(uplink, remote, 6)
        public, = unpack("!H", sent[:2])
        assert (public == port) == (client == uplink)
        assert sent[13] == 2
        wan.ip(remote, uplink, 6, tcp(service, public, 5000, isn + 1, 0x12))
        got = lan.recv_ip(remote, client, 6)
        assert unpack("!HHII", got[:12]) == (service, port, 5000, isn + 1)
        lan.ip(client, remote, 6, tcp(port, service, isn + 1, 5001, 0x10))
        got = wan.recv_ip(uplink, remote, 6)
        assert unpack("!HHII", got[:12]) == (public, service, isn + 1, 5001)
        return public

    # HTTP just closed with FINs. A new connection needs fresh permission.
    denied_syn(mapped)
    mapped = establish(1000)
    lan.ip(client, remote, 6, tcp(port, service, 1001, 5001, 0x14))
    assert wan.recv_ip(uplink, remote, 6)[13] == 0x14
    denied_syn(mapped)
    mapped = establish(90_000)
    wan.ip(remote, uplink, 6, tcp(service, mapped, 5001, 90_001, 0x18, b"legitimate reply"))
    got = lan.recv_ip(remote, client, 6)
    assert got[20:] == b"legitimate reply"


def management(lan, root, epoch, client, dst, cmd):
    # The CLI uses an actual UDP socket; bridge its opaque datagrams at L2.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as bridge:
        bridge.bind(("127.0.0.1", 0))
        bridge.settimeout(3)
        args = [TARGET / "debug/mgmt-cli", root / "mgmt.key",
                f"127.0.0.1:{bridge.getsockname()[1]}", cmd]
        with subprocess.Popen(args, stdout=subprocess.PIPE) as cli:
            # A HELLO for a quote and the claim for a nonce (both version 2),
            # then the command (version 1). The router answers every one of
            # them. The CLI starts over when an answer is slow to arrive.
            versions = []
            while versions[-1:] != [1]:
                data, peer = bridge.recvfrom(1500)
                versions.append(data[0])
                if data[0] == 1:
                    assert len(data) == 25 + len(cmd.encode())
                    assert int.from_bytes(data[5:9], "little") == int(epoch)
                else:
                    assert data[0] == 2 and len(data) == 41
                lan.ip(client, dst, 17, pack("!HHHH", 42000, 51800, 8 + len(data), 0) + data)
                reply = lan.recv_ip(dst, client, 17, 64)
                assert unpack("!HH", reply[:4]) == (51800, 42000)
                bridge.sendto(b"stray", peer)
                bridge.sendto(reply[8:], peer)
            assert versions[:2] == [2, 2], versions
            output, _ = cli.communicate(timeout=4)
            assert cli.returncode == 0
            return output, data


def verify(root, wan, lan, log, qemu, previous, model, diagnostics):
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline and qemu.poll() is None:
        text = log.read_bytes() if log.exists() else b""
        ready = re.search(rb"router ready: ports=2 epoch=(\d+)", text)
        if ready:
            break
        if b"HALT:" in text or b"PANIC " in text:
            raise RuntimeError(f"firmware halted starting {model}")
        time.sleep(0.1)
    else:
        raise RuntimeError("firmware did not start forwarding")
    assert b"ExitBootServices OK" in text
    chips = re.findall(rb"port \d+ (?:WAN|LAN) \S+ (\w+)", text)
    assert chips == [model.capitalize().encode()] * 2, chips
    if diagnostics:
        assert text.count(MODELS[model]) == 2
    epoch = ready[1].decode()
    topology = re.search(rb"rsdp=[^\r\n]+", text)[0]
    assert (b"ecam=false" if previous else b"ecam=true") in topology
    if not previous:
        assert b"iommu=1" in topology
    print(topology.decode())
    lan.receive(lambda b: b[12:14] == b"\x86\xdd" and b[54] == 134, timeout=10)
    lan.arp(H4, L4)
    if previous:
        old_epoch, replay = previous
        assert int(epoch) == int(old_epoch) + 1
        lan.ip(H4, L4, 17, pack("!HHHH", 42000, 51800, len(replay) + 8, 0) + replay)
        try:
            lan.receive(lambda b: b[12:14] == b"\x08\x00" and b[23] == 17, 0.3)
        except TimeoutError:
            pass
        else:
            raise AssertionError("accepted pre-reboot command")
        output, _ = management(lan, root, epoch, H4, L4, "STATS")
        assert b"local_tcp_dropped=0" in output
        print("NVRAM epoch advanced; stale management datagram rejected")
        return
    wan.arp(G4, W4)
    lan.ndp(H6, L6)
    wan.ndp(G6, W6)
    for args in [(H4, W4, R4), (H6, H6, R6)]:
        ping(lan, wan, *args)
        udp(lan, wan, *args)
        mapped = http(lan, wan, *args)
        tcp_reuse(lan, wan, *args, mapped)
    if not diagnostics:
        # Force both DMA queues on both ports through wraparound.
        for _ in range(256):
            ping(lan, wan, H4, W4, R4)
    lan.ip(H4, L4, 6, tcp(30000, 80, 11, 0, 2))
    lan.ip(H6, L6, 6, tcp(30001, 80, 11, 0, 2))
    try:
        lan.receive(lambda b: b[20 if b[12:14] == b"\x86\xdd" else 23] == 6, 0.3)
    except TimeoutError:
        pass
    else:
        raise AssertionError("unexpected local TCP response")
    stats, replay = management(lan, root, epoch, H4, L4, "STATS")
    assert b"nat44=3 fw6=3 local_tcp_dropped=2" in stats, stats
    perf, _ = management(lan, root, epoch, H4, L4, "SHOW_TABLES perf")
    summary, *ports = perf.decode("ascii").splitlines()
    assert "nat44_new=" in summary and len(ports) == 2, perf
    for row in ports:
        counts = {k: int(v) for k, v in (x.split("=") for x in row.split()[1:])}
        assert 0 < counts["rx_db"] <= counts["rx_bursts"] <= counts["rx"], row
        # The initial pair of DAD solicitations shares a TX doorbell.
        assert 0 < counts["tx_db"] < counts["tx"] and counts["tx_drops"] == 0, row
    assert b"uptime_ms=" in management(lan, root, epoch, H6, L6, "PING")[0]
    qemu.stdin.write(b"stats\r")
    qemu.stdin.flush()
    deadline = time.monotonic() + 8
    while b"local_tcp_dropped=2" not in log.read_bytes():
        if time.monotonic() > deadline:
            raise AssertionError("serial stats timed out")
        time.sleep(0.05)
    if diagnostics:
        diagnostic = log.read_bytes()
        assert b"PCI " in diagnostic and b"bars=" in diagnostic and b"rx [" in diagnostic
    print(f"OVMF/{model}: ARP, NDP, NAT44, native IPv6, ping, UDP filtering, HTTP, TCP reuse authorization, local TCP silence, serial and encrypted CLI OK")
    print(stats.decode().strip())
    assert b"rebooting" in management(lan, root, epoch, H4, L4, "REBOOT")[0]
    assert qemu.wait(timeout=5) == 0
    return epoch, replay


def verify_startup_failure(log, qemu):
    marker = b"HALT: active or invalid DMAR/IVRS; direct DMA unavailable"
    deadline = time.monotonic() + 35
    while time.monotonic() < deadline and qemu.poll() is None:
        text = log.read_bytes() if log.exists() else b""
        assert b"router ready:" not in text, "started forwarding with an unsafe DMA topology"
        if marker in text and b"restarting in 30 s" in text:
            break
        if b"PANIC " in text:
            raise AssertionError("startup fault caused a panic")
        time.sleep(0.1)
    else:
        raise AssertionError("did not reject the invalid IVRS table")
    started = time.monotonic()
    assert qemu.wait(timeout=45) == 0, "startup failure did not reset the machine"
    elapsed = time.monotonic() - started
    assert elapsed >= 25, f"startup reset was too early: {elapsed:.1f} s"
    assert b"router ready:" not in log.read_bytes()
    print(f"OVMF/invalid-IVRS: refused startup and reset after {elapsed:.1f} s", flush=True)


def main(root):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nic", choices=MODELS, help="run one NIC model (default: both)")
    parser.add_argument("--features", choices=["bringup-diag"])
    opts = parser.parse_args()
    if not shutil.which(os.environ.get("QEMU", "qemu-system-x86_64")):
        raise SystemExit("Install qemu-system-x86 or set QEMU to the emulator path.")
    if not Path(CODE).is_file() or not Path(VARS).is_file():
        raise SystemExit("Install OVMF or set OVMF_CODE and OVMF_VARS to a matching pair.")
    (root / "mgmt.key").write_bytes(os.urandom(32))
    (root / "mgmt.key").chmod(0o600)
    (root / "router.conf").write_text(
        f"ports={WAN.hex(':')},{LAN.hex(':')}\n"
        f"wan={W4}/24,{G4}\nwan6={W6},{G6}\nlan={L4}\nprefix=2001:db8:2::/56\ndhcp4=false\ndhcp6=false\n")
    subprocess.run(["cargo", "build", "--locked", "-p", "mgmt-cli"], check=True)
    features = ["--features", opts.features] if opts.features else []
    subprocess.run(["cargo", "xtask", "image", "--config", root, *features], check=True)
    models = (opts.nic,) if opts.nic else MODELS
    for model in models:
        shutil.copyfile(VARS, root / "vars.fd")
        previous = boot(root, model, bool(opts.features), None)
        boot(root, model, bool(opts.features), previous)
    # An IVRS table shorter than its fixed header has a valid ACPI checksum,
    # but cannot establish the state of DMA remapping. OVMF does not need an
    # AMD remapper to pass this table to the image.
    (root / "invalid-ivrs.bin").write_bytes(bytes(11))
    shutil.copyfile(VARS, root / "vars.fd")
    boot(root, next(iter(models)), bool(opts.features), None, invalid_remapper=True)


def boot(root, model, diagnostics, previous, invalid_remapper=False):
    log = root / "serial"
    wan, lan = Wire(WAN, GATE), Wire(LAN, HOST)
    machine = "pc" if previous else "q35"
    print(f"Booting {machine} with two {model} NICs" + (" (invalid IVRS)" if invalid_remapper else ""), flush=True)
    args = [os.environ.get("QEMU", "qemu-system-x86_64"), "-machine", f"{machine},accel=tcg",
            "-m", "256", "-smp", "1", "-cpu", "max", "-nodefaults", "-no-reboot", "-display", "none",
            "-monitor", "none", "-serial", "stdio",
            "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={CODE}",
            "-drive", f"if=pflash,unit=1,format=raw,file={root}/vars.fd",
            "-drive", f"if=none,id=router_disk,format=raw,file={root}/build/tinyrouter.img",
            "-device", "ide-hd,drive=router_disk,bootindex=1",
            "-boot", "strict=on"]
    if os.environ.get("QEMU_DATA"):
        args += ["-L", os.environ["QEMU_DATA"]]
    if not previous:
        args += ["-device", "intel-iommu"]
    if invalid_remapper:
        args += ["-acpitable", f"sig=IVRS,rev=2,data={root}/invalid-ivrs.bin"]
    for i, wire in enumerate((wan, lan)):
        args += ["-netdev", f"socket,id=n{i},fd={wire.child.fileno()}",
                 "-device", f"{model},addr={i + 3},netdev=n{i},mac={wire.router.hex(':')},romfile="]
    with log.open("wb") as out, subprocess.Popen(
        args, pass_fds=(wan.child.fileno(), lan.child.fileno()), stdin=subprocess.PIPE, stdout=out
    ) as qemu:
        wan.child.close()
        lan.child.close()
        try:
            if invalid_remapper:
                return verify_startup_failure(log, qemu)
            return verify(root, wan, lan, log, qemu, previous, model, diagnostics)
        except Exception:
            if log.exists():
                print(log.read_bytes()[-3000:].decode(errors="replace"))
            raise
        finally:
            qemu.terminate()
            wan.sock.close()
            lan.sock.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("verification requires Python assertions")
    with tempfile.TemporaryDirectory(prefix="tinyrouter-") as directory:
        main(Path(directory).resolve())
