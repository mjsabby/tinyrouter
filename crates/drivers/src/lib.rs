#![no_std]

mod e1000;
mod igc;
mod realtek;
mod ring;

use core::sync::atomic::{Ordering, fence};
use hal::{
    Dma,
    pci::{Device, Mmio},
};
pub use ring::SLAB_SIZE;
use ring::{Rings, next};
pub use router::NicDriver;
use router::{Doorbells, Mac, PacketBuf};

#[derive(Clone, Copy, Debug)]
pub enum Chip {
    E1000,
    E1000e,
    Igc,
    Rtl8168,
    Rtl8125,
}

impl Chip {
    pub fn detect(d: &Device) -> Option<Self> {
        match (d.vendor, d.device) {
            (0x8086, 0x100e) => Some(Self::E1000),
            (0x8086, 0x10d3) => Some(Self::E1000e),
            (0x8086, 0x125b | 0x125c | 0x125d | 0x15f3) => Some(Self::Igc),
            (0x10ec, 0x8168) => Some(Self::Rtl8168),
            (0x10ec, 0x8125) => Some(Self::Rtl8125),
            _ => None,
        }
    }
}

pub struct Nic {
    chip: Chip,
    device: Device,
    regs: Mmio,
    mac: Mac,
    rings: Rings,
    stalled: Option<u64>,
    offline: bool,
    pace: Pace,
}

const RETRY_FIRST: u64 = 5000;
const RETRY_SLOWEST: u64 = 60_000;
const TX_FREE_THRESHOLD: usize = 32;

/// When a controller may next be restarted, and the wait after that. A
/// restart holds up forwarding on every port while it runs, so a controller
/// that keeps failing, or a link that keeps dropping with frames queued,
/// gets one at growing intervals instead of one each time.
struct Pace {
    at: u64,
    wait: u64,
}

impl Pace {
    const fn new() -> Self {
        Self {
            at: 0,
            wait: RETRY_FIRST,
        }
    }

    /// Whether a restart may run now. If so, the next one waits longer.
    fn take(&mut self, now: u64) -> bool {
        if now < self.at {
            return false;
        }
        self.at = now.saturating_add(self.wait);
        self.wait = self.wait.saturating_mul(2).min(RETRY_SLOWEST);
        true
    }

    /// A port that has needed none for a while starts over.
    fn settle(&mut self, now: u64) {
        if now.saturating_sub(self.at) >= RETRY_SLOWEST {
            self.wait = RETRY_FIRST;
        }
    }
}

/// Something worth knowing during bring-up that does not stop a restart.
fn note(_message: &str) {
    #[cfg(feature = "bringup-diag")]
    hal::serialln!("{_message}");
}

impl Nic {
    pub fn attach(mut device: Device, slab: Dma) -> Result<Self, &'static str> {
        let chip = Chip::detect(&device).ok_or("unsupported PCI ID")?;
        let size = match chip {
            Chip::Rtl8168 => 0x100,
            Chip::Rtl8125 => 0x4802,
            Chip::E1000 | Chip::E1000e => 0x6000,
            Chip::Igc => 0xe100,
        };
        let regs = device
            .prepare(size, !matches!(chip, Chip::E1000))
            .ok_or("PCI BAR, interrupts or ASPM")?;
        let rings = Rings::new(slab).ok_or("invalid DMA region")?;
        let mut nic = Self {
            chip,
            device,
            regs,
            rings,
            mac: [0; 6],
            stalled: None,
            offline: true,
            pace: Pace::new(),
        };
        nic.restart()?;
        Ok(nic)
    }

    /// Each driver first asks its controller to stop while bus mastering is
    /// still on, so that requests in flight can drain, resets it, and only
    /// then takes it off the bus to rebuild the rings.
    fn restart(&mut self) -> Result<(), &'static str> {
        self.offline = true;
        let result = match self.chip {
            Chip::E1000 | Chip::E1000e => {
                e1000::init(&self.regs, &self.rings, self.chip, &mut self.device)
            }
            Chip::Igc => igc::init(&self.regs, &self.rings, &mut self.device),
            Chip::Rtl8168 | Chip::Rtl8125 => {
                realtek::init(&self.regs, &self.rings, self.chip, &mut self.device)
            }
        };
        let mac = result.inspect_err(|_| {
            self.device.disable_dma();
        })?;
        if mac == [0; 6] || mac[0] & 1 != 0 || (self.mac != [0; 6] && self.mac != mac) {
            self.device.disable_dma();
            return Err("invalid or changed permanent address");
        }
        self.rings.head = 0;
        self.rings.tail = 0;
        self.rings.clean = 0;
        self.rings.split = false;
        self.rings.rx_pending = None;
        self.rings.tx_pending = false;
        self.stalled = None;
        self.mac = mac;
        self.offline = false;
        Ok(())
    }

    fn drain_tx(&mut self) {
        let r = &mut self.rings;
        let old = r.clean;
        while r.clean != r.tail {
            let done = match self.chip {
                Chip::E1000 | Chip::E1000e | Chip::Igc => r.tx.read(r.clean, 3) & 1 != 0,
                Chip::Rtl8168 | Chip::Rtl8125 => r.tx.read(r.clean, 0) & realtek::OWN == 0,
            };
            if !done {
                break;
            }
            fence(Ordering::Acquire);
            r.clean = next(r.clean);
        }
        if old != r.clean {
            self.stalled = None;
            // A Realtek TxPoll can be lost during a burst. Re-kick on
            // progress, coalescing with any new TX in this poll.
            if r.clean != r.tail && matches!(self.chip, Chip::Rtl8168 | Chip::Rtl8125) {
                r.tx_pending = true;
            }
        }
    }
}

impl NicDriver for Nic {
    fn mac_addr(&self) -> Mac {
        self.mac
    }
    fn link_up(&self) -> bool {
        if self.offline {
            return false;
        }
        match self.chip {
            Chip::E1000 | Chip::E1000e | Chip::Igc => {
                let s = self.regs.read32(8);
                s != u32::MAX && s & 2 != 0
            }
            Chip::Rtl8168 | Chip::Rtl8125 => {
                let s = self.regs.read8(0x6c);
                s != u8::MAX && s & 2 != 0
            }
        }
    }

    fn poll_link(&mut self, now: u64) -> bool {
        if self.offline {
            // A failed restart is tried again, at growing intervals, rather
            // than leaving the port dead until someone power-cycles the box.
            if self.pace.take(now) {
                match self.restart() {
                    Ok(()) => hal::serialln!("port {:02x?} back online", self.mac),
                    Err(reason) => {
                        hal::serialln!("port {:02x?} still offline: {reason}", self.mac);
                    }
                }
            }
            // Down for this sample either way: the router then starts over
            // with neighbors and address detection once the port is back.
            return false;
        }
        // Even an isolated packet must be reaped before checking for a stall.
        self.drain_tx();
        let up = self.link_up();
        if self.rings.clean == self.rings.tail {
            self.stalled = None;
            self.pace.settle(now);
            return up;
        }
        if up && now.saturating_sub(*self.stalled.get_or_insert(now)) < 2000 {
            return true;
        }
        // Some controllers never complete outstanding TX after carrier loss.
        // Reset the controller before reusing descriptors. The port is down
        // until then, so the router also invalidates the neighbor cache. If
        // one restart has just run, as when whoever holds the other end of
        // the cable keeps dropping the link, the port stays down until the
        // next is due: frames complete on their own once the link is back,
        // or they do not and the restart comes then.
        if self.pace.take(now) {
            hal::serialln!("TX stalled, resetting {:02x?}", self.mac);
            if let Err(reason) = self.restart() {
                hal::serialln!("port offline: {reason}");
            }
        }
        false
    }

    fn mtu(&self) -> u16 {
        1500
    }

    fn try_rx(&mut self) -> Option<PacketBuf> {
        let mut pkt = PacketBuf::EMPTY;
        let received = self.try_rx_into(&mut pkt);
        self.flush();
        received.map(|()| pkt)
    }

    fn try_rx_into(&mut self, pkt: &mut PacketBuf) -> Option<()> {
        if self.offline {
            return None;
        }
        match self.chip {
            Chip::E1000 | Chip::E1000e => e1000::receive(&mut self.rings, pkt),
            Chip::Igc => igc::receive(&mut self.rings, pkt),
            Chip::Rtl8168 | Chip::Rtl8125 => realtek::receive(&mut self.rings, pkt),
        }?;
        #[cfg(feature = "bringup-diag")]
        hal::serialln!(
            "rx {:02x?} {} {:02x?}",
            self.mac,
            pkt.bytes().len(),
            pkt.bytes()
                .get(..pkt.bytes().len().min(54))
                .unwrap_or_default()
        );
        Some(())
    }

    fn try_tx(&mut self, pkt: PacketBuf) -> Result<(), PacketBuf> {
        if !self.enqueue_tx(&pkt) {
            return Err(pkt);
        }
        self.flush();
        Ok(())
    }

    fn enqueue_tx(&mut self, pkt: &PacketBuf) -> bool {
        if self.offline || !(14..=1514).contains(&pkt.bytes().len()) {
            return false;
        }
        // Multiple input bursts can converge on one output in a single poll.
        if self.rings.tx_free() == 0 {
            self.drain_tx();
            if self.rings.tx_free() == 0 {
                return false;
            }
        }
        let r = &mut self.rings;
        let len = r.transmit(pkt);
        match self.chip {
            Chip::E1000 | Chip::E1000e => e1000::transmit(r, len),
            Chip::Igc => igc::transmit(r, len),
            Chip::Rtl8168 | Chip::Rtl8125 => realtek::transmit(r, len),
        }
        r.tail = next(r.tail);
        r.tx_pending = true;
        true
    }

    fn reclaim_tx(&mut self) {
        if !self.offline && self.rings.tx_free() < TX_FREE_THRESHOLD {
            self.drain_tx();
        }
    }

    fn flush(&mut self) -> Doorbells {
        let r = &mut self.rings;
        if self.offline || (r.rx_pending.is_none() && !r.tx_pending) {
            return Doorbells::default();
        }
        let rx = r.rx_pending.take();
        let tx = core::mem::take(&mut r.tx_pending);
        let published = Doorbells {
            rx: rx.is_some(),
            tx,
            tx_low: tx && r.tx_free() < TX_FREE_THRESHOLD,
        };
        let (rdt, tdt) = match self.chip {
            Chip::E1000 | Chip::E1000e => (e1000::RDT, e1000::TDT),
            Chip::Igc => (igc::RDT, igc::TDT),
            Chip::Rtl8168 | Chip::Rtl8125 => {
                realtek::kick(&self.regs, self.chip);
                return published;
            }
        };
        fence(Ordering::SeqCst);
        if let Some(last) = rx {
            self.regs.write32(rdt, last);
        }
        if tx {
            self.regs.write32(tdt, r.tail as u32);
        }
        published
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_that_keeps_dropping_is_restarted_at_growing_intervals() {
        let mut pace = Pace::new();
        // The link drops once a second for five minutes with frames queued.
        let restarts = (0..300_000u64).step_by(1000).filter(|t| pace.take(*t));
        assert!(restarts.eq([0, 5000, 15_000, 35_000, 75_000, 135_000, 195_000, 255_000]));
        // Not while the last interval is still running, nor just after it.
        pace.settle(374_999);
        assert!(pace.take(315_000) && !pace.take(374_999));
        // A minute of quiet beyond it, and a stall is handled at once again.
        pace.settle(435_000);
        assert!(pace.take(435_000) && !pace.take(439_999) && pace.take(440_000));
    }
}
