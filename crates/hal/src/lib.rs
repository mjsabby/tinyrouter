#![no_std]

mod acpi;
mod clock;
mod firmware;
mod io;
pub mod pci;
pub mod serial;

pub use clock::Instant;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
#[doc(hidden)]
pub use firmware::enter;
pub use firmware::{Dma, Platform};

/// The ACPI reset register when it is a byte in I/O space: bit 31, then
/// the port in bits 8-23 and the value to write in bits 0-7.
static ACPI_RESET: AtomicU32 = AtomicU32::new(0);
/// The UEFI runtime services table, kept for ResetSystem.
static RUNTIME: AtomicUsize = AtomicUsize::new(0);

/// The only entry into the hardware layer. The firmware owns the image handle
/// and system table; no pointer or Boot Services object escapes to the router.
#[macro_export]
macro_rules! entry {
    ($run:path, $managed:expr, $bytes:expr) => {
        #[unsafe(no_mangle)]
        pub unsafe extern "efiapi" fn efi_main(image: usize, table: usize) -> usize {
            // SAFETY: This symbol is entered once by x86-64 UEFI with its ABI.
            unsafe { $crate::enter(image, table, $run, $managed, $bytes) }
        }
    };
}

pub fn halt() -> ! {
    loop {
        // SAFETY: Entered in ring 0, only after the firmware has ceded control.
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) }
    }
}

/// Every way this platform may offer to restart, one after another: the
/// ACPI reset register, the PCI reset control register (hard reset, then
/// with a power cycle), the keyboard controller, UEFI ResetSystem, and
/// finally a deliberate triple fault. Halting is what is left if a machine
/// survives all of them.
pub fn reset() -> ! {
    let acpi = ACPI_RESET.load(Ordering::Relaxed);
    if acpi != 0 {
        io::out8((acpi >> 8) as u16, acpi as u8);
        Instant::delay_ms(100);
    }
    for kind in [0x06, 0x0e] {
        io::out8(0xcf9, 0x02);
        Instant::delay_ms(1);
        io::out8(0xcf9, kind);
        Instant::delay_ms(100);
    }
    io::out8(0x64, 0xfe);
    Instant::delay_ms(100);
    firmware::reset_system(RUNTIME.load(Ordering::Relaxed));
    let empty = [0u8; 10];
    // SAFETY: Deliberately unrecoverable. With an empty interrupt descriptor
    // table the breakpoint cannot be delivered, nor the faults that follow,
    // and the processor resets on the third.
    unsafe { core::arch::asm!("lidt [{}]", "int3", in(reg) empty.as_ptr()) }
    halt()
}

pub fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let (rsp, rbp, rip, cr2, cr3): (u64, u64, u64, u64, u64);
    // SAFETY: The boot image runs at CPL0. Only read register snapshots.
    unsafe {
        core::arch::asm!(
            "mov {}, rsp", "mov {}, rbp", "lea {}, [rip]", "mov {}, cr2", "mov {}, cr3",
            out(reg) rsp, out(reg) rbp, out(reg) rip, out(reg) cr2, out(reg) cr3,
            options(nostack, nomem, preserves_flags)
        );
    }
    serial::log(format_args!(
        "PANIC {info}\nrip={rip:x} rsp={rsp:x} rbp={rbp:x} cr2={cr2:x} cr3={cr3:x}\n"
    ));
    // Nobody may be near enough to power-cycle an unattended router, so it
    // restarts rather than halts. The pause leaves the message readable and
    // keeps a fault that recurs at every boot from spinning.
    Instant::delay_ms(5000);
    reset()
}
