//! RTL8111/8168 and RTL8125 in single-queue C+ descriptor mode.
use crate::ring::{DEPTH, LAST, Rings, next};
use crate::{Chip, note};
use core::sync::atomic::{Ordering, fence};
use hal::{
    Instant,
    pci::{Device, Mmio},
};
use router::{FRAME_SIZE, Mac, PacketBuf};

const CMD: usize = 0x37;
const CONFIG: usize = 0x50;
pub const OWN: u32 = 1 << 31;
const EOR: u32 = 1 << 30;
const FS: u32 = 1 << 29;
const LS: u32 = 1 << 28;
const RX_ERRORS: u32 = 0xf << 19;
const LENGTH: u32 = 0x3fff;

fn descriptor(slot: usize, addr: u64, flags: u32, size: u32) -> [u32; 4] {
    let end = if slot == LAST { EOR } else { 0 };
    [
        flags | end | (size & LENGTH),
        0,
        addr as u32,
        (addr >> 32) as u32,
    ]
}

fn rx_length(status: u32) -> Option<usize> {
    if status & (OWN | FS | LS | RX_ERRORS) != FS | LS {
        return None;
    }
    let len = (status & LENGTH) as usize;
    // C+ writes the four CRC bytes into the buffer.
    (18..=FRAME_SIZE)
        .contains(&len)
        .then(|| len.checked_sub(4))?
}

fn rearm(r: &Rings, i: usize) {
    r.rx.write(i, descriptor(i, r.rx.buffer(i), OWN, FRAME_SIZE as u32));
}

struct Profile {
    ocp: bool,
    auto_fifo: bool,
    fetch: u32,
}

fn profile(chip: Chip, tx_config: u32) -> Option<Profile> {
    // The PCI device ID alone cannot select the PHY transport. Do not apply
    // this sequence to unknown revisions or the DASH-managed DP/EP variants.
    let xid = (tx_config >> 20) & 0x7cf;
    let (ocp, auto_fifo, fetch) = match (chip, xid) {
        (Chip::Rtl8168, 0x380..=0x387) => (false, false, 7 << 13),
        (Chip::Rtl8168, 0x3c0..=0x3cf) => (false, false, 3 << 14),
        (Chip::Rtl8168, 0x280..=0x287 | 0x2c0..=0x2c7) => (false, false, 1 << 15),
        (Chip::Rtl8168, 0x2c8..=0x2cf | 0x480 | 0x481 | 0x488..=0x48f) => (false, true, 3 << 14),
        (Chip::Rtl8168, 0x4c0 | 0x509 | 0x541 | 0x5c8 | 0x6c0) => (true, true, 3 << 14 | 1 << 11),
        (Chip::Rtl8125, 0x609) => (true, false, 8 << 27),
        // 0x681 is the 8125BP, a DASH part like the 8168DP/EP: not accepted.
        (Chip::Rtl8125, 0x641 | 0x688..=0x68b | 0x708) => (true, false, 8 << 27 | 1 << 11),
        _ => return None,
    };
    Some(Profile {
        ocp,
        auto_fifo,
        fetch,
    })
}

fn mac_write(m: &Mmio, reg: u16, val: u16) {
    m.write32(0xb0, 1 << 31 | u32::from(reg) << 15 | u32::from(val));
}

fn mac_modify(m: &Mmio, reg: u16, clear: u16, set: u16) {
    m.write32(0xb0, u32::from(reg) << 15);
    mac_write(m, reg, (m.read32(0xb0) as u16 & !clear) | set);
}

/// The FIFO waits are advisory, as in the reference driver.
fn leave_oob(m: &Mmio, newer: bool) {
    m.write32(0xf0, m.read32(0xf0) | 1 << 19);
    Instant::delay_ms(2);
    m.write8(CMD, m.read8(CMD) & !0x0c);
    Instant::delay_ms(1);
    m.write8(0xd3, m.read8(0xd3) & !0x80);
    mac_modify(m, 0xe8de, 1 << 14, 0);
    let fifo = |late| {
        if !Instant::wait(20, || m.read8(0xd3) & 2 != 0) {
            note(late);
        }
    };
    fifo("Realtek OOB FIFO not ready");
    if newer {
        for (reg, val) in [(0xc0aa, 0x07d0), (0xc0a6, 0x0150), (0xc01e, 0x5555)] {
            mac_write(m, reg, val);
        }
    } else {
        mac_modify(m, 0xe8de, 0, 1 << 15);
    }
    fifo("Realtek LL-share FIFO not ready");
}

fn phy(m: &Mmio, ocp: bool, reg: u32, value: Option<u16>) -> Option<u16> {
    let (port, addr) = if ocp {
        (0xb8, (0xa400 | reg << 1) << 15)
    } else {
        (0x60, reg << 16)
    };
    m.write32(port, addr | value.map_or(0, |n| 1 << 31 | u32::from(n)));
    if !Instant::wait(10, || (m.read32(port) >> 31 != 0) == value.is_none()) {
        return None;
    }
    Some(m.read32(port) as u16)
}

fn start_phy(m: &Mmio, ocp: bool) -> Option<()> {
    if !ocp {
        phy(m, false, 31, Some(0))?;
    }
    let caps = phy(m, ocp, 4, None)?;
    let control = phy(m, ocp, 0, None)?;
    if caps == u16::MAX || control == u16::MAX {
        return None;
    }
    // No PAUSE advertisement; power up, leave isolation, restart autonegotiation.
    phy(m, ocp, 4, Some(caps & !0x0c00))?;
    phy(m, ocp, 0, Some((control & !0xcc00) | 0x1200))?;
    Some(())
}

pub fn init(m: &Mmio, r: &Rings, chip: Chip, device: &mut Device) -> Result<Mac, &'static str> {
    let newer = matches!(chip, Chip::Rtl8125);
    let tx_config = m.read32(0x40);
    #[cfg(feature = "bringup-diag")]
    hal::serialln!("Realtek XID={:03x}", (tx_config >> 20) & 0x7cf);
    let rev = profile(chip, tx_config).ok_or("unsupported Realtek MAC revision")?;
    if rev.ocp {
        leave_oob(m, newer);
    }
    m.write8(CMD, 0x10);
    if !Instant::wait(100, || m.read8(CMD) & 0x10 == 0) {
        return Err("Realtek reset");
    }
    // Quiet after its reset. Keep it off the bus while the rings are rebuilt.
    if !device.disable_dma() {
        return Err("PCI master did not stop");
    }
    m.write8(CONFIG, 0xc0);
    if newer {
        m.write32(0x38, 0);
        m.write32(0x3c, u32::MAX);
        m.write8(0x34, 0);
        m.write32(0x4500, 0);
        m.write16(0x4800, 0);
        // Select the 16-byte TX layout, not the newer descriptor format.
        mac_modify(m, 0xeb58, 1, 0);
    } else {
        m.write16(0x3c, 0);
        m.write16(0x3e, u16::MAX);
        m.write16(0xe2, 0);
    }
    if rev.ocp || rev.auto_fifo {
        m.write8(0x53, m.read8(0x53) & !0x80);
        m.write8(0x56, m.read8(0x56) & !1);
    }
    if rev.ocp {
        m.write32(0xf0, m.read32(0xf0) & !(1 << 19));
    }
    let mac = [0, 1, 2, 3, 4, 5].map(|i| m.read8(i));
    // PCIe parts have native 64-bit C+ descriptors. PCIDAC is a legacy
    // PCI bit; leave debug selection, VLAN stripping and checksums off.
    m.write16(0xe0, m.read16(0xe0) & 0x2000);
    for i in 0..DEPTH {
        rearm(r, i);
        r.tx.write(i, descriptor(i, r.tx.buffer(i), 0, 0));
    }
    fence(Ordering::SeqCst);
    for (hi, lo, addr) in [(0x24, 0x20, r.tx.base()), (0xe8, 0xe4, r.rx.base())] {
        m.write32(hi, (addr >> 32) as u32);
        m.write32(lo, addr as u32);
    }
    m.write16(0xda, FRAME_SIZE as u16);
    m.write8(0xec, if rev.auto_fifo { 0x27 } else { 0x3f });
    m.write32(0x0c, u32::MAX);
    m.write32(0x08, u32::MAX);
    m.write8(CONFIG, 0);
    let _ = m.read8(CMD);
    start_phy(m, rev.ocp).ok_or("Realtek PHY")?;
    if !device.enable_dma() {
        return Err("Realtek bus mastering");
    }
    m.write8(CMD, 0x0c);
    m.write32(0x40, 3 << 24 | 7 << 8 | u32::from(rev.auto_fifo) << 7);
    m.write32(0x44, rev.fetch | 7 << 8 | 0x0e);
    if m.read8(CMD) & 0x0c != 0x0c {
        return Err("Realtek RX/TX disabled");
    }
    Ok(mac)
}

pub fn receive(r: &mut Rings) -> Option<PacketBuf> {
    let i = r.head;
    let status = r.rx.read(i, 0);
    if status & OWN != 0 {
        return None;
    }
    fence(Ordering::Acquire);
    let pkt = rx_length(status).and_then(|len| r.receive(len));
    rearm(r, i);
    r.head = next(i);
    pkt
}

pub fn kick(m: &Mmio, chip: Chip) {
    fence(Ordering::SeqCst);
    if matches!(chip, Chip::Rtl8125) {
        m.write16(0x90, 1);
    } else {
        m.write8(0x38, 0x40);
    }
}

pub fn transmit(m: &Mmio, r: &mut Rings, chip: Chip, len: u32) {
    let i = r.tail;
    r.tx.write(i, descriptor(i, r.tx.buffer(i), OWN | FS | LS, len));
    r.tail = next(i);
    kick(m, chip);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguish_phy_transport_and_reject_unhandled_revisions() {
        assert!(profile(Chip::Rtl8168, 0x3c00_0000).is_some_and(|p| !p.ocp));
        assert!(profile(Chip::Rtl8168, 0x5410_0000).is_some_and(|p| p.ocp));
        assert!(profile(Chip::Rtl8125, 0x6410_0000).is_some_and(|p| p.ocp));
        assert!(profile(Chip::Rtl8168, 0x5020_0000).is_none());
        assert!(profile(Chip::Rtl8125, u32::MAX).is_none());
        // DASH-managed parts of either family.
        for (chip, xid) in [
            (Chip::Rtl8125, 0x681),
            (Chip::Rtl8168, 0x502),
            (Chip::Rtl8168, 0x28a),
        ] {
            assert!(profile(chip, xid << 20).is_none());
        }
        assert!(profile(Chip::Rtl8125, 0x688 << 20).is_some());
    }

    #[test]
    fn wraps_only_the_final_descriptor_and_preserves_the_address() {
        let dma = 0x1234_5678_9abc_d000;
        for i in 0..DEPTH {
            let [status, opts, lo, hi] = descriptor(i, dma, OWN | FS | LS, 1514);
            assert_eq!((opts, lo, hi), (0, 0x9abc_d000, 0x1234_5678));
            assert_eq!(status & EOR != 0, next(i) == 0);
            assert_eq!(status & !EOR, 0xb000_05ea);
            assert_eq!(rx_length(status), None);
            assert_eq!(rx_length(status & !OWN), Some(1510));
        }
    }

    #[test]
    fn strips_fcs_only_on_complete_error_free_receive() {
        let good = FS | LS | EOR;
        assert_eq!(rx_length(good | 1518), Some(1514));
        for bad in [
            FS | 64,
            LS | 64,
            good | 3,
            good | 2049,
            good | 64 | (1 << 21),
        ] {
            assert_eq!(rx_length(bad), None);
        }
        assert_eq!(descriptor(0, 0, 0, u32::MAX)[0], 0x3fff);
    }
}
