#![no_std]

mod acpi;
mod clock;
mod firmware;
mod io;
pub mod pci;
pub mod serial;

pub use clock::Instant;
#[doc(hidden)]
pub use firmware::enter;
pub use firmware::{Dma, Platform};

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

pub fn reset() -> ! {
    io::out8(0x64, 0xfe);
    Instant::delay_ms(100);
    io::out8(0xcf9, 0x06);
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
    halt()
}
