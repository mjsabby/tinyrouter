//! Single-owner, single-core PCI configuration access. ECAM addresses in
//! MCFG are relative to bus zero, even when StartBus is nonzero.
use crate::io::{in16, in32, out16, out32};
use core::ptr::{read_volatile, write_volatile};

#[derive(Clone, Copy)]
struct Range {
    base: u64,
    segment: u16,
    start: u8,
    end: u8,
}

pub struct Bus {
    ranges: [Option<Range>; 8],
    range: usize,
    cursor: u32,
}

impl Bus {
    pub(crate) const fn legacy() -> Self {
        Self {
            ranges: [None; 8],
            range: 0,
            cursor: 0,
        }
    }

    pub(crate) fn add(&mut self, base: u64, segment: u16, start: u8, end: u8) {
        if base == 0 || base & 0xfffff != 0 || base >= (1 << 47) - (1 << 28) || start > end {
            return;
        }
        if self
            .ranges
            .iter()
            .flatten()
            .any(|r| r.segment == segment && r.end >= start && r.start <= end)
        {
            return;
        }
        if let Some(slot) = self.ranges.iter_mut().find(|r| r.is_none()) {
            *slot = Some(Range {
                base,
                segment,
                start,
                end,
            });
        }
    }

    pub fn ecam(&self) -> bool {
        self.ranges[0].is_some()
    }
}

impl Iterator for Bus {
    type Item = Device;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let range = if self.ecam() {
                (*self.ranges.get(self.range)?)?
            } else if self.range == 0 {
                Range {
                    base: 0,
                    segment: 0,
                    start: 0,
                    end: 255,
                }
            } else {
                return None;
            };
            self.cursor = self.cursor.max(u32::from(range.start) << 8);
            if self.cursor >> 8 > u32::from(range.end) {
                self.range = self.range.checked_add(1)?;
                self.cursor = 0;
                continue;
            }
            let bdf = self.cursor;
            let mut dev = Device {
                segment: range.segment,
                bus: (bdf >> 8) as u8,
                slot: ((bdf >> 3) & 31) as u8,
                function: (bdf & 7) as u8,
                vendor: 0,
                device: 0,
                ecam: (range.base != 0).then_some(range.base.checked_add(u64::from(bdf) << 12)?),
                port: 0x8000_0000 | bdf << 8,
            };
            let id = dev.read32(0);
            dev.vendor = id as u16;
            dev.device = (id >> 16) as u16;
            let absent = matches!(dev.vendor, 0xffff | 0);
            let skip = dev.function == 0 && (absent || dev.read32(0x0c) & (1 << 23) == 0);
            self.cursor = self.cursor.checked_add(if skip { 8 } else { 1 })?;
            if !absent {
                return Some(dev);
            }
        }
    }
}

pub struct Device {
    pub segment: u16,
    pub bus: u8,
    pub slot: u8,
    pub function: u8,
    pub vendor: u16,
    pub device: u16,
    ecam: Option<u64>,
    port: u32,
}

impl Device {
    fn read32(&self, at: u8) -> u32 {
        let addr = at & !3;
        if let Some(base) = self.ecam {
            // SAFETY: MCFG names a firmware-mapped PCI config page and addr is dword aligned.
            unsafe { read_volatile((base | u64::from(addr)) as *const u32) }
        } else {
            out32(0xcf8, self.port | u32::from(addr));
            in32(0xcfc)
        }
    }

    fn write32(&mut self, at: u8, value: u32) {
        let addr = at & !3;
        if let Some(base) = self.ecam {
            // SAFETY: As in read32, to an aligned device configuration register.
            unsafe { write_volatile((base | u64::from(addr)) as *mut u32, value) }
        } else {
            out32(0xcf8, self.port | u32::from(addr));
            out32(0xcfc, value);
        }
    }

    fn read16(&self, at: u8) -> u16 {
        let addr = at & !1;
        if let Some(base) = self.ecam {
            // SAFETY: As in read32; only touch the selected 16-bit field.
            unsafe { read_volatile((base | u64::from(addr)) as *const u16) }
        } else {
            out32(0xcf8, self.port | u32::from(addr & !3));
            in16(0xcfc | u16::from(addr & 2))
        }
    }

    fn write16(&mut self, at: u8, value: u16) {
        let addr = at & !1;
        if let Some(base) = self.ecam {
            // SAFETY: Same aligned halfword as read16. Avoid W1C bits in neighboring fields.
            unsafe { write_volatile((base | u64::from(addr)) as *mut u16, value) }
        } else {
            out32(0xcf8, self.port | u32::from(addr & !3));
            out16(0xcfc | u16::from(addr & 2), value);
        }
    }

    pub fn bars(&self) -> [u32; 6] {
        [0x10, 0x14, 0x18, 0x1c, 0x20, 0x24].map(|reg| self.read32(reg))
    }

    fn mask_interrupts(&mut self, disable_aspm: bool) -> Option<()> {
        let mut express = false;
        if self.read16(6) & 0x10 != 0 {
            let mut pos = self.read32(0x34) as u8;
            for _ in 0..48 {
                if pos == 0 {
                    break;
                }
                if pos < 0x40 || pos & 3 != 0 {
                    return None;
                }
                let cap = self.read16(pos);
                let ctrl = pos.checked_add(2)?;
                match cap as u8 {
                    0x05 => self.write16(ctrl, self.read16(ctrl) & !1),
                    0x11 => self.write16(ctrl, self.read16(ctrl) & !0x8000),
                    0x10 if disable_aspm => {
                        let link = pos.checked_add(0x10)?;
                        self.write16(link, self.read16(link) & !0x103);
                        express = self.read16(link) & 3 == 0;
                    }
                    _ => {}
                }
                pos = (cap >> 8) as u8;
            }
            if pos != 0 {
                return None;
            }
        }
        (!disable_aspm || express).then_some(())
    }

    /// Quiesce DMA before sizing the first memory BAR. Never treat an I/O
    /// BAR or the high half of a 64-bit BAR as an independent memory window.
    pub fn prepare(&mut self, minimum: usize, disable_aspm: bool) -> Option<Mmio> {
        let command = (self.read16(4) | 1 << 10) & !7;
        self.write16(4, command);
        self.mask_interrupts(disable_aspm)?;
        let mut at = 0x10u8;
        while at <= 0x24 {
            let low = self.read32(at);
            if low & 1 != 0 || low == 0 {
                at = at.checked_add(4)?;
                continue;
            }
            let wide = match low & 6 {
                0 => false,
                4 if at < 0x24 => true,
                _ => return None,
            };
            let upper = at.checked_add(4)?;
            let high = if wide { self.read32(upper) } else { 0 };
            let base = (u64::from(high) << 32) | u64::from(low & !15);
            self.write32(at, u32::MAX);
            if wide {
                self.write32(upper, u32::MAX);
            }
            let mask_hi = if wide { self.read32(upper) } else { u32::MAX };
            let mask = (u64::from(mask_hi) << 32) | u64::from(self.read32(at) & !15);
            if wide {
                self.write32(upper, high);
            }
            self.write32(at, low);
            let size = (!mask).checked_add(1)?;
            if base < 0x10_0000
                || !size.is_power_of_two()
                || size < minimum as u64
                || base & mask != base
                || base.checked_add(size)? > 1 << 47
            {
                return None;
            }
            self.write16(4, command | 2);
            return Some(Mmio {
                base: base as usize,
                size: size as usize,
            });
        }
        None
    }

    pub fn enable_dma(&mut self) -> bool {
        self.write16(4, self.read16(4) | 0x406);
        let cmd = self.read16(4);
        cmd != u16::MAX && cmd & 0x406 == 0x406
    }

    pub fn disable_dma(&mut self) -> bool {
        self.write16(4, self.read16(4) & !4);
        self.read16(4) & 4 == 0
    }
}

pub struct Mmio {
    base: usize,
    size: usize,
}

macro_rules! register {
    ($read:ident, $write:ident, $ty:ty) => {
        #[inline]
        pub fn $read(&self, offset: usize) -> $ty {
            let Some(p) = self.address::<$ty>(offset) else {
                return <$ty>::MAX;
            };
            // SAFETY: The BAR is firmware-mapped UC, and address checked size and alignment.
            unsafe { read_volatile(p) }
        }

        #[inline]
        pub fn $write(&self, offset: usize, val: $ty) {
            if let Some(p) = self.address::<$ty>(offset) {
                // SAFETY: Same checked, aligned, non-RAM window as the volatile read.
                unsafe { write_volatile(p, val) }
            }
        }
    };
}

impl Mmio {
    pub fn base(&self) -> usize {
        self.base
    }

    fn address<T>(&self, offset: usize) -> Option<*mut T> {
        if !offset.is_multiple_of(align_of::<T>())
            || offset.checked_add(size_of::<T>())? > self.size
        {
            return None;
        }
        Some(self.base.checked_add(offset)? as *mut T)
    }

    register!(read8, write8, u8);
    register!(read16, write16, u16);
    register!(read32, write32, u32);
}
