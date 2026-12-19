use super::*;

const ROOT: usize = 128;
const CHILD: usize = 512;

#[repr(align(4096))]
struct Memory([u8; 4096]);

impl Memory {
    fn address(&self, at: usize) -> u64 {
        self.0.as_ptr() as u64 + at as u64
    }

    fn checksum(&mut self, at: usize, len: usize, field: usize) {
        self.0[at + field] = 0;
        let sum = self.0[at..at + len]
            .iter()
            .fold(0u8, |a, b| a.wrapping_add(*b));
        self.0[at + field] = 0u8.wrapping_sub(sum);
    }

    fn table(&mut self, at: usize, signature: &[u8; 4], data: &[u8]) {
        let len = 36 + data.len();
        self.0[at..at + len].fill(0);
        self.0[at..at + 4].copy_from_slice(signature);
        self.0[at + 4..at + 8].copy_from_slice(&(len as u32).to_le_bytes());
        self.0[at + 8] = 1;
        self.0[at + 36..at + len].copy_from_slice(data);
        self.checksum(at, len, 9);
    }

    fn root(&mut self, child: Option<u64>) {
        match child {
            Some(address) => self.table(ROOT, b"XSDT", &address.to_le_bytes()),
            None => self.table(ROOT, b"XSDT", &[]),
        }
        self.0[..36].fill(0);
        self.0[..8].copy_from_slice(b"RSD PTR ");
        self.0[15] = 2;
        self.0[20..24].copy_from_slice(&36u32.to_le_bytes());
        let root = self.address(ROOT);
        self.0[24..32].copy_from_slice(&root.to_le_bytes());
        self.checksum(0, 20, 8);
        self.checksum(0, 36, 32);
    }

    fn discover(&self) -> Option<Topology> {
        // The descriptor covers this live, aligned allocation, so Map's
        // physical reads exercise the real parser without touching hardware.
        let mut descriptor = [0; 40];
        descriptor[..4].copy_from_slice(&9u32.to_le_bytes());
        descriptor[8..16].copy_from_slice(&self.address(0).to_le_bytes());
        descriptor[24..32].copy_from_slice(&1u64.to_le_bytes());
        Map {
            bytes: &descriptor,
            stride: descriptor.len(),
        }
        .discover(self.address(0))
    }
}

#[test]
fn valid_acpi_without_mcfg_keeps_legacy_pci_available() {
    let mut memory = Memory([0; 4096]);
    memory.table(CHILD, b"FACP", &[]);
    memory.root(Some(memory.address(CHILD)));
    let topology = memory.discover().unwrap();
    assert!(!topology.pci.ecam());
    assert_eq!(topology.remappers.count(), 0);
    assert!(topology.remappers.direct_dma());
}

#[test]
fn an_unreadable_or_malformed_root_has_no_topology() {
    assert!(
        Map {
            bytes: &[],
            stride: 40
        }
        .discover(0)
        .is_none()
    );
    let mut memory = Memory([0; 4096]);
    memory.root(None);
    memory.0[8] ^= 1;
    assert!(memory.discover().is_none());
    memory.root(None);
    memory.table(ROOT, b"RSDT", &[]);
    assert!(memory.discover().is_none());
    memory.root(None);
    memory.table(ROOT, b"XSDT", &[0]);
    assert!(memory.discover().is_none());
}

#[test]
fn an_unvalidated_child_cannot_authorize_direct_dma() {
    let mut memory = Memory([0; 4096]);
    memory.table(CHILD, b"FACP", &[]);
    memory.0[CHILD + 10] ^= 1;
    memory.root(Some(memory.address(CHILD)));
    assert!(!memory.discover().unwrap().remappers.direct_dma());
    memory.root(Some(memory.address(8192)));
    assert!(!memory.discover().unwrap().remappers.direct_dma());
    for signature in [b"DMAR", b"IVRS"] {
        // A checksummed table with a truncated hardware-definition entry.
        let mut data = [0; 16];
        data[14..16].copy_from_slice(&3u16.to_le_bytes());
        memory.table(CHILD, signature, &data);
        memory.root(Some(memory.address(CHILD)));
        assert!(!memory.discover().unwrap().remappers.direct_dma());
    }
}
