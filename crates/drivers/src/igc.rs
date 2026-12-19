//! Intel I225/I226, advanced one-buffer RX and TX data descriptors, queue 0.
use crate::e1000::{mac, program, rearm};
use crate::note;
use crate::ring::{DEPTH, LAST, Rings, next};
use core::sync::atomic::{Ordering, fence};
use hal::{
    Instant,
    pci::{Device, Mmio},
};
use router::{Mac, PacketBuf};

const CTRL: usize = 0;
const STATUS: usize = 8;
const EECD: usize = 0x10;
const MDIC: usize = 0x20;
const RCTL: usize = 0x100;
const TCTL: usize = 0x400;
const EEER: usize = 0xe30;
const IPCNFG: usize = 0xe38;
const IMC: usize = 0x150c;
const EIMC: usize = 0x1528;
const SWSM: usize = 0x5b50;
const SWFW: usize = 0x5b5c;
const RX: usize = 0xc000;
const TX: usize = 0xe000;
const SRRCTL: usize = RX + 0x0c;
const RXDCTL: usize = RX + 0x28;
const TXDCTL: usize = TX + 0x28;
const ENABLE: u32 = 1 << 25;
const RESET: u32 = 1 << 26;

fn mask(m: &Mmio) {
    m.write32(IMC, u32::MAX);
    m.write32(EIMC, u32::MAX);
    let _ = m.read32(0x1500);
    let _ = m.read32(0x1580);
}

fn semaphore(m: &Mmio, acquire: bool) -> bool {
    // Firmware may still be using the PHY. Protect SW_FW_SYNC itself with SWSM.
    for _ in 0..100 {
        if m.read32(SWSM) & 1 != 0 {
            Instant::delay_ms(1);
            continue;
        }
        m.write32(SWSM, m.read32(SWSM) | 2);
        let mut done = false;
        if m.read32(SWSM) & 2 != 0 {
            let sync = m.read32(SWFW);
            if !acquire || sync & 0x0002_0002 == 0 {
                m.write32(SWFW, if acquire { sync | 2 } else { sync & !2 });
                done = (m.read32(SWFW) & 2 != 0) == acquire;
            }
        }
        m.write32(SWSM, m.read32(SWSM) & !3);
        if done {
            return true;
        }
        Instant::delay_ms(5);
    }
    false
}

fn mdio(m: &Mmio, phy: u32, reg: u32, value: Option<u16>) -> Option<u16> {
    let op = value.map_or(1 << 27, |data| 1 << 26 | u32::from(data));
    m.write32(MDIC, phy << 21 | reg << 16 | op);
    if !Instant::wait(50, || m.read32(MDIC) & 1 << 28 != 0) {
        return None;
    }
    let result = m.read32(MDIC);
    (result & 1 << 30 == 0 && (result >> 16) & 31 == reg).then_some(result as u16)
}

fn disable_eee(m: &Mmio) -> Option<()> {
    m.write32(IPCNFG, m.read32(IPCNFG) & !0x1c);
    m.write32(EEER, m.read32(EEER) & !0x70000);
    if m.read32(IPCNFG) & 0x1c != 0 || m.read32(EEER) & 0x70000 != 0 {
        return None;
    }
    let phy = [0, 1]
        .into_iter()
        .find(|&a| mdio(m, a, 2, None).is_some_and(|id| !matches!(id, 0 | 0xffff)))?;
    let write = |reg, val| mdio(m, phy, reg, Some(val));
    // Clause 45 auto-negotiation MMD through Clause 22 registers 13 and 14.
    // Clear only 100/1000BASE-T and 2.5GBASE-T EEE advertisements.
    for (register, mask) in [(60, 6), (62, 1)] {
        write(13, 7)?;
        write(14, register)?;
        write(13, 0x4007)?;
        let old = mdio(m, phy, 14, None)?;
        write(14, old & !mask)?;
        let verified = mdio(m, phy, 14, None)?;
        write(13, 0)?;
        if verified & mask != 0 {
            return None;
        }
    }
    let advertise = mdio(m, phy, 4, None)?;
    write(4, advertise & !0x0c00)?;
    let control = mdio(m, phy, 0, None)?;
    write(0, (control & !0x0c00) | 0x1200)?;
    Some(())
}

pub fn init(m: &Mmio, r: &Rings, device: &mut Device) -> Result<Mac, &'static str> {
    // As in the reference driver, a controller that does not confirm in
    // time is reset all the same.
    m.write32(CTRL, m.read32(CTRL) | 4);
    if !Instant::wait(100, || m.read32(STATUS) & (1 << 19) == 0) {
        note("igc PCIe master still busy");
    }
    mask(m);
    m.write32(RCTL, 0);
    m.write32(TCTL, 8);
    let _ = m.read32(STATUS);
    Instant::delay_ms(10);
    m.write32(CTRL, m.read32(CTRL) | RESET);
    Instant::delay_ms(5);
    if !Instant::wait(200, || {
        m.read32(CTRL) & RESET == 0 && m.read32(EECD) & 0x200 != 0
    }) {
        return Err("igc NVM/reset");
    }
    // Quiet after its reset. Keep it off the bus while the rings are rebuilt.
    if !device.disable_dma() {
        return Err("PCI master did not stop");
    }
    mask(m);
    m.write32(0x18, m.read32(0x18) | 1 << 28); // CTRL_EXT.DRV_LOAD
    let addr = mac(m);
    m.write32(0x5404, m.read32(0x5404) | 1 << 31);
    m.write32(CTRL, (m.read32(CTRL) & !0x1800_1b05) | 0x40);
    m.write32(0x2160, 0);
    m.write32(0x2168, 0);
    if !semaphore(m, true) {
        return Err("igc PHY busy");
    }
    let disabled = disable_eee(m);
    if !semaphore(m, false) || disabled.is_none() {
        return Err("igc EEE/MDIO");
    }

    m.write32(0x5818, 0); // MRQC: no RSS or multi-queue steering.
    for index in 0..4usize {
        let offset = index << 6;
        m.write32(RXDCTL | offset, 0);
        m.write32(TXDCTL | offset, 0);
    }
    for i in 0..DEPTH {
        rearm(r, i);
        r.tx.write(i, [0; 4]);
    }
    program(m, RX, r.rx.base());
    program(m, TX, r.tx.base());
    m.write32(SRRCTL, 1 << 25 | 4 << 8 | 2);
    if !device.enable_dma() {
        return Err("igc bus mastering");
    }
    m.write32(TCTL, (m.read32(TCTL) & !0xff0) | 1 << 24 | 15 << 4 | 8 | 2);
    m.write32(RCTL, 1 << 26 | 1 << 15 | 1 << 4 | 2);
    // Polling needs immediate writeback, even for an isolated packet.
    m.write32(RXDCTL, ENABLE | 8 << 8 | 8);
    m.write32(TXDCTL, ENABLE | 1 << 8 | 8);
    if !Instant::wait(100, || m.read32(RXDCTL) & m.read32(TXDCTL) & ENABLE != 0) {
        return Err("igc queue enable");
    }
    fence(Ordering::SeqCst);
    m.write32(RX + 0x18, LAST as u32);
    Ok(addr)
}

pub fn receive(m: &Mmio, r: &mut Rings) -> Option<PacketBuf> {
    let i = r.head;
    let status = r.rx.read(i, 2);
    if status & 1 == 0 {
        return None;
    }
    fence(Ordering::Acquire);
    let eop = status & 2 != 0;
    let pkt = if eop && !r.split && status & (1 << 31) == 0 {
        r.receive((r.rx.read(i, 3) & 0xffff) as usize)
    } else {
        None
    };
    r.split = !eop;
    rearm(r, i);
    r.head = next(i);
    fence(Ordering::SeqCst);
    m.write32(RX + 0x18, i as u32);
    pkt
}

fn data_descriptor(addr: u64, len: u32) -> [u32; 4] {
    let command = 1 << 29 | 1 << 27 | 1 << 25 | 1 << 24 | 3 << 20;
    [addr as u32, (addr >> 32) as u32, command | len, len << 14]
}

pub fn transmit(m: &Mmio, r: &mut Rings, len: u32) {
    r.tx.write(r.tail, data_descriptor(r.tx.buffer(r.tail), len));
    r.tail = next(r.tail);
    fence(Ordering::SeqCst);
    m.write32(TX + 0x18, r.tail as u32);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advanced_tx_reports_status_and_inserts_crc_without_offload() {
        for len in [60, 64, 1514] {
            let [lo, hi, cmd, info] = data_descriptor(0x1234_5678_9abc_d000, len);
            assert_eq!((lo, hi), (0x9abc_d000, 0x1234_5678));
            assert_eq!(cmd & 0xffff_0000, 0x2b30_0000);
            assert_eq!(cmd & 0xffff, len);
            assert_eq!((info >> 14, info & 0x3fff), (len, 0));
        }
    }
}
