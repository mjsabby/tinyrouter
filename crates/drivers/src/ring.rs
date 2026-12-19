use core::ptr::{copy_nonoverlapping, read_volatile, write_volatile};
use core::sync::atomic::{Ordering, fence};
use hal::Dma;
use router::{FRAME_SIZE, PacketBuf};

pub const DEPTH: usize = 256;
pub const LAST: usize = DEPTH - 1;
pub const BYTES: usize = DEPTH * 16;
pub const SLAB_SIZE: usize = BYTES * 2 + DEPTH * FRAME_SIZE * 2;
const _: () = assert!(DEPTH.is_power_of_two() && BYTES.is_multiple_of(FRAME_SIZE));

pub fn next(slot: usize) -> usize {
    slot.wrapping_add(1) & LAST
}

pub struct Queue {
    base: usize,
    buffers: usize,
}

impl Queue {
    pub fn base(&self) -> u64 {
        self.base as u64
    }

    pub fn buffer(&self, slot: usize) -> u64 {
        self.buffers
            .wrapping_add((slot & LAST).wrapping_mul(FRAME_SIZE)) as u64
    }

    fn ptr(&self, slot: usize, field: usize) -> *mut u32 {
        self.base
            .wrapping_add((slot & LAST) << 4)
            .wrapping_add((field & 3) << 2) as *mut u32
    }

    pub fn read(&self, slot: usize, field: usize) -> u32 {
        // SAFETY: ptr confines this aligned dword to a live DMA ring. The device
        // may update it independently, so never construct Rust references to it.
        unsafe { read_volatile(self.ptr(slot, field)) }
    }

    pub fn write(&self, slot: usize, [a, b, c, d]: [u32; 4]) {
        // SAFETY: Only called on a software-owned descriptor. Publish word zero
        // last for devices with an OWN bit, after all data and address fields.
        unsafe {
            write_volatile(self.ptr(slot, 3), d);
            write_volatile(self.ptr(slot, 2), c);
            write_volatile(self.ptr(slot, 1), b);
            fence(Ordering::Release);
            write_volatile(self.ptr(slot, 0), a);
        }
    }
}

pub struct Rings {
    _slab: Dma,
    pub rx: Queue,
    pub tx: Queue,
    pub head: usize,
    pub tail: usize,
    pub clean: usize,
    pub split: bool,
    pub rx_pending: Option<u32>,
    pub tx_pending: bool,
}

impl Rings {
    pub fn new(slab: Dma) -> Option<Self> {
        let base = slab.base();
        if !base.is_multiple_of(4096) || slab.size() < SLAB_SIZE {
            return None;
        }
        base.checked_add(SLAB_SIZE)?;
        let buffers = base.checked_add(2 * BYTES)?;
        Some(Self {
            _slab: slab,
            rx: Queue { base, buffers },
            tx: Queue {
                base: base.checked_add(BYTES)?,
                buffers: buffers.checked_add(DEPTH * FRAME_SIZE)?,
            },
            head: 0,
            tail: 0,
            clean: 0,
            split: false,
            rx_pending: None,
            tx_pending: false,
        })
    }

    pub fn tx_free(&self) -> usize {
        // Keep one slot empty so tail == clean always means idle.
        self.clean.wrapping_sub(next(self.tail)) & LAST
    }

    pub fn receive(&self, len: usize, pkt: &mut PacketBuf) -> Option<()> {
        if !(14..=FRAME_SIZE).contains(&len) {
            return None;
        }
        // SAFETY: The caller acquired the completed descriptor. These bytes
        // are initialized and CPU-owned until the caller rearms it.
        let data =
            unsafe { core::slice::from_raw_parts(self.rx.buffer(self.head) as *const u8, len) };
        pkt.copy_from(data)
    }

    pub fn transmit(&self, pkt: &PacketBuf) -> u32 {
        let data = pkt.bytes();
        let dst = self.tx.buffer(self.tail) as *mut u8;
        let len = data.len().max(60);
        // SAFETY: Caller checked space in the TX ring. PacketBuf is bounded by
        // FRAME_SIZE and is disjoint from DMA pages. Zero short-frame padding
        // so a device cannot send bytes left by a previous owner of this slot.
        unsafe {
            copy_nonoverlapping(data.as_ptr(), dst, data.len());
            core::ptr::write_bytes(dst.add(data.len()), 0, len.saturating_sub(data.len()));
        }
        len as u32
    }
}
