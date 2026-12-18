use crate::io::{in8, in32, out8};
use core::sync::atomic::{AtomicU64, Ordering};

static START: AtomicU64 = AtomicU64::new(0);
static PER_MS: AtomicU64 = AtomicU64::new(1);

fn ticks() -> u64 {
    // SAFETY: RDTSC and LFENCE are available in the x86-64 UEFI execution environment.
    unsafe {
        core::arch::x86_64::_mm_lfence();
        core::arch::x86_64::_rdtsc()
    }
}

fn acpi_pm(port: u16) -> Option<u64> {
    let start = in32(port);
    let begin = ticks();
    for _ in 0..2_000_000 {
        // Both the 24- and 32-bit variants have the same low 24 bits.
        let delta = in32(port).wrapping_sub(start) & 0xff_ffff;
        if delta >= 35_795 {
            if delta > 357_955 {
                return None;
            }
            return ticks()
                .wrapping_sub(begin)
                .checked_mul(3_579_545)?
                .checked_div(u64::from(delta).checked_mul(1000)?);
        }
    }
    None
}

fn pit() -> Option<u64> {
    let state = in8(0x61);
    out8(0x61, state & !3);
    out8(0x43, 0xb0);
    let [lo, hi] = 11932u16.to_le_bytes();
    out8(0x42, lo);
    out8(0x42, hi);
    let begin = ticks();
    out8(0x61, (state & !2) | 1);
    let done = (0..2_000_000).any(|_| in8(0x61) & 0x20 != 0);
    let elapsed = ticks().wrapping_sub(begin);
    out8(0x61, state);
    done.then_some(elapsed / 10)
}

pub(crate) fn calibrate(
    port: Option<u16>,
    stall: extern "efiapi" fn(usize) -> usize,
) -> Option<u64> {
    let valid = |t: &u64| (10_000..=20_000_000).contains(t);
    let per_ms = port
        .and_then(acpi_pm)
        .filter(valid)
        .or_else(|| pit().filter(valid))
        .or_else(|| {
            let start = ticks();
            (stall(10_000) == 0)
                .then(|| ticks().wrapping_sub(start) / 10)
                .filter(valid)
        })?;
    PER_MS.store(per_ms, Ordering::Relaxed);
    START.store(ticks(), Ordering::Relaxed);
    Some(per_ms)
}

pub struct Instant;

impl Instant {
    pub fn now_ms() -> u64 {
        ticks()
            .wrapping_sub(START.load(Ordering::Relaxed))
            .checked_div(PER_MS.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn delay_ms(ms: u64) {
        let start = ticks();
        let wait = ms.saturating_mul(PER_MS.load(Ordering::Relaxed));
        while ticks().wrapping_sub(start) < wait {
            core::hint::spin_loop();
        }
    }

    pub fn wait(ms: u64, mut ready: impl FnMut() -> bool) -> bool {
        let start = Self::now_ms();
        while !ready() {
            if Self::now_ms().saturating_sub(start) >= ms {
                return false;
            }
            core::hint::spin_loop();
        }
        true
    }
}
