//! Queue zero, 16-byte legacy descriptors on QEMU's 82540EM and 82574L.
use crate::ring::{BYTES, DEPTH, LAST, Rings, next};
use crate::{Chip, note};
use core::sync::atomic::{Ordering, fence};
use hal::{
    Instant,
    pci::{Device, Mmio},
};
use router::{Mac, PacketBuf};

const RDBAL: usize = 0x2800;
const TDBAL: usize = 0x3800;
pub const RDT: usize = RDBAL + 0x18;
pub const TDT: usize = TDBAL + 0x18;
const RESET: u32 = 1 << 26;
const RCTL: usize = 0x100;
const TCTL: usize = 0x400;
const IMC: usize = 0xd8;
const GIO_MASTER_DISABLE: u32 = 1 << 2;
const GIO_MASTER_ENABLE: u32 = 1 << 19;
const EXTCNF_CTRL: usize = 0xf00;
const MDIO_OWNERSHIP: u32 = 1 << 5;
const RFCTL: usize = 0x5008;
const RFCTL_EXTEN: u32 = 1 << 15;

pub fn mac(regs: &Mmio) -> Mac {
    let [a, b, c, d] = regs.read32(0x5400).to_le_bytes();
    let [e, f, _, _] = regs.read32(0x5404).to_le_bytes();
    [a, b, c, d, e, f]
}

pub fn program(regs: &Mmio, base: usize, addr: u64) {
    regs.write32(base, addr as u32);
    regs.write32(base.wrapping_add(4), (addr >> 32) as u32);
    regs.write32(base.wrapping_add(8), BYTES as u32);
    regs.write32(base.wrapping_add(0x10), 0);
    fence(Ordering::SeqCst);
    regs.write32(base.wrapping_add(0x18), 0);
}

pub fn rearm(r: &Rings, i: usize) {
    let addr = r.rx.buffer(i);
    r.rx.write(i, [addr as u32, (addr >> 32) as u32, 0, 0]);
}

pub fn recycle(r: &mut Rings, eop: bool) {
    r.split = !eop;
    rearm(r, r.head);
    // RDT names the last rearmed slot, including discarded fragments.
    r.rx_pending = Some(r.head as u32);
    r.head = next(r.head);
}

/// Neither wait is a reason to give up: like the reference driver, go on
/// to the reset whether or not the controller confirmed in time.
fn prepare_82574(regs: &Mmio) {
    regs.write32(0, regs.read32(0) | GIO_MASTER_DISABLE);
    if !Instant::wait(100, || regs.read32(8) & GIO_MASTER_ENABLE == 0) {
        note("e1000e PCIe master still busy");
    }
    // The 82574 shares PHY management with firmware across a MAC reset.
    if !Instant::wait(100, || {
        regs.write32(EXTCNF_CTRL, regs.read32(EXTCNF_CTRL) | MDIO_OWNERSHIP);
        regs.read32(EXTCNF_CTRL) & MDIO_OWNERSHIP != 0
    }) {
        note("e1000e MDIO ownership not granted");
    }
}

fn configure_82574(regs: &Mmio) -> Result<(), &'static str> {
    if !Instant::wait(100, || regs.read32(0x10) & (1 << 9) != 0) {
        return Err("e1000e NVM auto-read");
    }
    Instant::delay_ms(25);
    regs.write32(0, regs.read32(0) & !GIO_MASTER_DISABLE);
    regs.write32(0x5818, 0); // MRQC: no RSS or queue 1
    regs.write32(0x5000, 0); // RXCSUM: the router verifies checksums
    // Disable iSCSI/NFS filtering and clear EXTEN before RCTL.EN. Extended
    // writeback puts DD and packet length in different words from legacy RX.
    regs.write32(RFCTL, 1 | 1 << 6 | 1 << 7);
    if regs.read32(RFCTL) & RFCTL_EXTEN != 0 {
        return Err("e1000e legacy RX unavailable");
    }
    Ok(())
}

pub fn init(regs: &Mmio, r: &Rings, chip: Chip, device: &mut Device) -> Result<Mac, &'static str> {
    let pcie = matches!(chip, Chip::E1000e);
    regs.write32(IMC, u32::MAX);
    regs.write32(RCTL, 0);
    regs.write32(TCTL, 0);
    if pcie {
        prepare_82574(regs);
    }
    regs.write32(0, regs.read32(0) | RESET);
    Instant::delay_ms(5);
    if pcie {
        regs.write32(EXTCNF_CTRL, regs.read32(EXTCNF_CTRL) & !MDIO_OWNERSHIP);
    }
    if !Instant::wait(100, || regs.read32(0) & RESET == 0) {
        return Err("e1000 reset");
    }
    // Quiet after its reset. Keep it off the bus while the rings are rebuilt.
    if !device.disable_dma() {
        return Err("PCI master did not stop");
    }
    regs.write32(IMC, u32::MAX);
    let _ = regs.read32(0xc0);
    if pcie {
        configure_82574(regs)?;
    }
    let addr = mac(regs);
    regs.write32(0x5404, regs.read32(0x5404) | 1 << 31);
    regs.write32(0, (regs.read32(0) & !(3 << 27)) | 1 << 6);
    for i in 0..DEPTH {
        rearm(r, i);
        r.tx.write(i, [0; 4]);
    }
    program(regs, RDBAL, r.rx.base());
    program(regs, TDBAL, r.tx.base());
    if !device.enable_dma() {
        return Err("e1000 bus mastering");
    }
    fence(Ordering::SeqCst);
    regs.write32(RDT, LAST as u32);
    regs.write32(0x410, 10 | 8 << 10 | 6 << 20);
    regs.write32(TCTL, 2 | 8 | 15 << 4 | 64 << 12);
    // EN, MPE, BAM, SECRC, 2048-byte buffers.
    regs.write32(RCTL, 2 | 1 << 4 | 1 << 15 | 1 << 26);
    Ok(addr)
}

pub fn receive(r: &mut Rings, pkt: &mut PacketBuf) -> Option<()> {
    let i = r.head;
    let status = r.rx.read(i, 3);
    if status & 1 == 0 {
        return None;
    }
    fence(Ordering::Acquire);
    let eop = status & 2 != 0;
    let received = if eop && !r.split && status & 0x9700 == 0 {
        r.receive((r.rx.read(i, 2) & 0xffff) as usize, pkt)
    } else {
        None
    };
    recycle(r, eop);
    received
}

pub fn transmit(r: &Rings, len: u32) {
    let addr = r.tx.buffer(r.tail);
    r.tx.write(
        r.tail,
        [addr as u32, (addr >> 32) as u32, len | 0x0b00_0000, 0],
    );
}
