use crate::pci::Bus;

pub(crate) struct Topology {
    pub pci: Bus,
    pub pm: Option<u16>,
    pub hpet: Option<u64>,
    /// FADT reset register (I/O port, value), when it is that simple.
    pub reset: Option<(u16, u8)>,
    pub remappers: Remappers,
}

#[derive(Default)]
pub(crate) struct Remappers {
    units: [Option<(u64, bool)>; 16],
    invalid: bool,
}

impl Remappers {
    pub fn count(&self) -> usize {
        self.units.iter().flatten().count()
    }

    fn collect(&mut self, table: &[u8], intel: bool) -> Option<()> {
        let mut rest = table.get(48..)?;
        while !rest.is_empty() {
            let len = usize::from(u16::from_le_bytes(get(rest, 2)?));
            if len < 4 {
                return None;
            }
            let (unit, tail) = rest.split_at_checked(len)?;
            rest = tail;
            let hardware = if intel {
                u16::from_le_bytes(get(unit, 0)?) == 0
            } else {
                matches!(unit.first()?, 0x10 | 0x11 | 0x40)
            };
            if !hardware {
                continue;
            }
            let base = u64_at(unit, 8)?;
            if !(0x10_0000..1 << 47).contains(&base) || !base.is_multiple_of(4096) {
                return None;
            }
            let item = Some((base, intel));
            if !self.units.contains(&item) {
                *self.units.iter_mut().find(|v| v.is_none())? = item;
            }
        }
        Some(())
    }

    /// Check only after ExitBootServices, when firmware may have stopped
    /// translation. Never turn off DMA protection on the operator's behalf.
    pub fn direct_dma(&self) -> bool {
        if self.invalid {
            return false;
        }
        for &(base, intel) in self.units.iter().flatten() {
            // SAFETY: Checksummed DRHD/IVHD entry identifies an identity-mapped,
            // page-aligned MMIO window. Only read aligned status/configuration fields.
            let active = unsafe {
                if intel {
                    let status = core::ptr::read_volatile((base | 0x1c) as *const u32);
                    let cap = core::ptr::read_volatile((base | 8) as *const u64);
                    status & (1 << 31) != 0
                        || (cap & 0x60 != 0
                            && core::ptr::read_volatile((base | 0x64) as *const u32) & 1 != 0)
                } else {
                    core::ptr::read_volatile((base | 0x18) as *const u64) & 1 != 0
                }
            };
            if active {
                return false;
            }
        }
        true
    }
}

fn get<const N: usize>(s: &[u8], i: usize) -> Option<[u8; N]> {
    s.get(i..)?.first_chunk().copied()
}

fn u32_at(s: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(get(s, i)?))
}

fn u64_at(s: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(get(s, i)?))
}

fn valid(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
}

pub(crate) struct Map<'a> {
    pub bytes: &'a [u8],
    pub stride: usize,
}

impl Map<'_> {
    fn region(&self, address: u64, size: usize) -> Option<&[u8]> {
        let end = address.checked_add(size as u64)?;
        if address == 0 || size > 1 << 20 || self.stride < 40 {
            return None;
        }
        for desc in self.bytes.chunks_exact(self.stride) {
            let base = u64_at(desc, 8)?;
            if matches!(u32_at(desc, 0)?, 5 | 6 | 9 | 10)
                && base <= address
                && base.checked_add(u64_at(desc, 24)?.checked_mul(4096)?)? >= end
            {
                // SAFETY: Entire range is in firmware runtime or ACPI memory,
                // identity mapped and reserved while we inspect it at boot.
                return Some(unsafe { core::slice::from_raw_parts(address as *const u8, size) });
            }
        }
        None
    }

    fn table(&self, address: u64) -> Option<&[u8]> {
        let header = self.region(address, 36)?;
        let b = self.region(address, u32_at(header, 4)? as usize)?;
        (b.len() >= 36 && valid(b)).then_some(b)
    }

    pub fn discover(&self, rsdp: u64) -> Option<Topology> {
        let r = self.region(rsdp, 20)?;
        if get::<8>(r, 0)? != *b"RSD PTR " || !valid(r) {
            return None;
        }
        let (root, stride, signature) = if *r.get(15)? >= 2 {
            let r = self.region(rsdp, 36)?;
            if !valid(r) {
                return None;
            }
            (self.table(u64_at(r, 24)?)?, 8, b"XSDT")
        } else {
            (self.table(u64::from(u32_at(r, 16)?))?, 4, b"RSDT")
        };
        let entries = root.get(36..)?;
        if root.get(..4)? != signature || !entries.len().is_multiple_of(stride) {
            return None;
        }
        let mut topology = Topology {
            pci: Bus::legacy(),
            pm: None,
            hpet: None,
            reset: None,
            remappers: Remappers::default(),
        };
        for address in entries.chunks_exact(stride) {
            let a = if stride == 8 {
                u64_at(address, 0)?
            } else {
                u64::from(u32_at(address, 0)?)
            };
            let Some(b) = self.table(a) else {
                // An unreadable or corrupt table can hide a remapper. Only a
                // complete, validated walk can establish that none is present.
                topology.remappers.invalid = true;
                continue;
            };
            match b.get(..4)? {
                sig @ (b"DMAR" | b"IVRS") => {
                    if topology.remappers.collect(b, sig == b"DMAR").is_none() {
                        topology.remappers.invalid = true;
                    }
                }
                b"MCFG" => {
                    // A truncated table must not discard what the walk has
                    // already found, remapping units included.
                    for entry in b.get(44..).unwrap_or_default().as_chunks::<16>().0 {
                        let segment = u16::from_le_bytes(get(entry, 8)?);
                        topology.pci.add(
                            u64_at(entry, 0)?,
                            segment,
                            *entry.get(10)?,
                            *entry.get(11)?,
                        );
                    }
                }
                b"FACP" => {
                    let extended = (b.get(208) == Some(&1)).then(|| u64_at(b, 212)).flatten();
                    topology.pm = extended
                        .filter(|v| *v != 0)
                        .or_else(|| u32_at(b, 76).map(u64::from))
                        .and_then(|v| u16::try_from(v).ok())
                        .filter(|p| *p != 0);
                    // RESET_REG_SUP, and a byte-wide register in I/O space.
                    if u32_at(b, 112).is_some_and(|flags| flags & (1 << 10) != 0)
                        && get::<3>(b, 116) == Some([1, 8, 0])
                    {
                        let port = u64_at(b, 120).and_then(|a| u16::try_from(a).ok());
                        topology.reset = port.filter(|p| *p != 0).zip(b.get(128).copied());
                    }
                }
                b"HPET" if b.get(40) == Some(&0) => topology.hpet = u64_at(b, 44),
                _ => {}
            }
        }
        Some(topology)
    }
}

#[cfg(test)]
#[allow(
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]
mod tests;
