use crate::acpi::Map;
use crate::pci::Bus;
use crate::{clock, serial, serialln};
use core::arch::asm;
use core::sync::atomic::Ordering;

const ERROR: usize = 1 << 63;
const INVALID_PARAMETER: usize = ERROR | 2;
const NOT_FOUND: usize = ERROR | 14;
const PAGE: usize = 4096;
const MAP_SIZE: usize = 256 * 1024;
const STACK_SIZE: usize = 16 * 1024 * 1024;
/// Seconds a start may take, a failed one's 30 s pause included, and the
/// code logged if it takes longer. The firmware reserves codes to 0xffff.
const WATCHDOG: usize = 120;
const WATCHDOG_CODE: u64 = 0x10000;

#[repr(C)]
struct Header {
    signature: u64,
    revision: u32,
    size: u32,
    crc: u32,
    reserved: u32,
}

#[repr(C)]
struct System {
    header: Header,
    vendor_to_out_handle: [usize; 5],
    console: *const Console,
    stderr: [usize; 2],
    runtime: *const Runtime,
    boot: *const Boot,
    count: usize,
    tables: *const Configuration,
}

#[repr(C)]
struct Console {
    reset: usize,
    output: extern "efiapi" fn(*const Console, *const u16) -> usize,
}

#[repr(C)]
struct Boot {
    header: Header,
    tpl: [usize; 2],
    allocate: extern "efiapi" fn(u32, u32, usize, *mut u64) -> usize,
    free: usize,
    memory_map: extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    pool_to_unload: [usize; 21],
    exit: extern "efiapi" fn(usize, usize) -> usize,
    count: usize,
    stall: extern "efiapi" fn(usize) -> usize,
    watchdog: extern "efiapi" fn(usize, u64, usize, *const u16) -> usize,
    connect_to_handles: [usize; 7],
    locate: extern "efiapi" fn(*const Guid, usize, *mut *const Rng) -> usize,
}

#[repr(C)]
struct Rng {
    info: usize,
    get: extern "efiapi" fn(*const Rng, *const Guid, usize, *mut u8) -> usize,
}

#[repr(C)]
struct Runtime {
    header: Header,
    time_to_convert: [usize; 6],
    get: extern "efiapi" fn(*const u16, *const Guid, *mut u32, *mut usize, *mut u32) -> usize,
    next: usize,
    set: extern "efiapi" fn(*const u16, *const Guid, u32, usize, *const u32) -> usize,
    monotonic: usize,
    reset: extern "efiapi" fn(u32, usize, usize, *const u8),
}

const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(core::mem::offset_of!(System, console) == 64);
    assert!(core::mem::offset_of!(System, boot) == 96);
    assert!(core::mem::offset_of!(Boot, exit) == 232);
    assert!(core::mem::offset_of!(Boot, watchdog) == 256);
    assert!(core::mem::offset_of!(Boot, locate) == 320);
    assert!(core::mem::offset_of!(Runtime, get) == 72);
    assert!(core::mem::offset_of!(Runtime, reset) == 104);
};

/// EfiResetCold through the runtime services table recorded at entry.
pub(crate) fn reset_system(table: usize) {
    // SAFETY: Zero, or the runtime table of the validated system table.
    // Runtime services stay mapped after ExitBootServices under the
    // firmware's page tables, which are still the ones in use.
    if let Some(rt) = unsafe { (table as *const Runtime).as_ref() } {
        (rt.reset)(0, 0, 0, core::ptr::null());
    }
}

#[derive(PartialEq, Eq)]
#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

#[repr(C)]
struct Configuration {
    guid: Guid,
    address: u64,
}

const ACPI2: Guid = Guid(
    0x8868e871,
    0xe4f1,
    0x11d3,
    [0xbc, 0x22, 0, 0x80, 0xc7, 0x3c, 0x88, 0x81],
);
const ACPI1: Guid = Guid(
    0xeb9d2d30,
    0x2d88,
    0x11d3,
    [0x9a, 0x16, 0, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
);
const OWNER: Guid = Guid(
    0x946c9a62,
    0x6ae4,
    0x47ee,
    [0x98, 0x67, 0x5a, 0xb9, 0x23, 0x95, 0x38, 0xc4],
);
const RNG: Guid = Guid(
    0x3152bca5,
    0xeade,
    0x433d,
    [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
);

/// A generator stuck on one value fills every word alike.
fn varied(bytes: &[u8; 48]) -> bool {
    let words = bytes.as_chunks::<8>().0;
    words.iter().any(|word| Some(word) != words.first())
}

/// 16 bytes of public boot salt, then 32 bytes of secret seed.
fn entropy(bs: &Boot) -> Result<[u8; 48], usize> {
    use core::arch::x86_64::{__cpuid, _rdrand64_step, _rdseed64_step};
    let mut ptr = core::ptr::null();
    let mut bytes = [0; 48];
    if (bs.locate)(&RNG, 0, &mut ptr) == 0 {
        // SAFETY: LocateProtocol returned the live EFI_RNG_PROTOCOL interface.
        if let Some(rng) = unsafe { ptr.as_ref() }
            && (rng.get)(rng, core::ptr::null(), bytes.len(), bytes.as_mut_ptr()) == 0
            && varied(&bytes)
        {
            return Ok(bytes);
        }
    }
    let rand = __cpuid(1).ecx & (1 << 30) != 0;
    let seed = __cpuid(0).eax >= 7 && __cpuid(7).ebx & (1 << 18) != 0;
    for part in bytes.as_chunks_mut::<8>().0 {
        let mut value = 0;
        let success = (0..128).any(|_| {
            // SAFETY: CPUID gates both optional instructions. Never use a failed result.
            unsafe {
                (seed && _rdseed64_step(&mut value) == 1)
                    || (rand && _rdrand64_step(&mut value) == 1)
            }
        });
        if !success {
            return Err(ERROR | 7);
        }
        *part = value.to_le_bytes();
    }
    if !varied(&bytes) {
        return Err(ERROR | 7);
    }
    Ok(bytes)
}

fn epoch(rt: &Runtime) -> Result<u32, usize> {
    let name = (*b"TinyRouterEpoch\0").map(u16::from);
    let mut size = 4;
    let mut old = 0;
    let mut attrs = 0;
    match (rt.get)(name.as_ptr(), &OWNER, &mut attrs, &mut size, &mut old) {
        NOT_FOUND => old = 0,
        0 if size == 4 && attrs == 3 => {}
        0 => return Err(INVALID_PARAMETER),
        e => return Err(e),
    }
    let new = old.checked_add(1).ok_or(INVALID_PARAMETER)?;
    // Non-volatile + boot-service access, not exposed to runtime software.
    let status = (rt.set)(name.as_ptr(), &OWNER, 3, 4, &new);
    if status != 0 {
        return Err(status);
    }
    let (mut stored, mut flags, mut length) = (0, 0, 4);
    if (rt.get)(name.as_ptr(), &OWNER, &mut flags, &mut length, &mut stored) != 0
        || flags != 3
        || length != 4
        || stored != new
    {
        return Err(ERROR | 7);
    }
    Ok(new)
}

pub struct Dma {
    address: usize,
    bytes: usize,
}

impl Dma {
    pub fn base(&self) -> usize {
        self.address
    }
    pub fn size(&self) -> usize {
        self.bytes
    }
}

pub struct Platform {
    pub pci: Bus,
    pub epoch: u32,
    pub boot_salt: [u8; 16],
    /// Secret per-boot entropy for the router. Every image needs it.
    pub seed: [u8; 32],
    pub slabs: [Option<Dma>; 4],
}

impl Boot {
    fn pages(&self, bytes: usize) -> Result<Dma, usize> {
        let pages = bytes.checked_add(PAGE - 1).ok_or(INVALID_PARAMETER)? / PAGE;
        let mut last = 0xffff_ffff;
        // AllocateMaxAddress, EfiLoaderData. Physical equals virtual on x86-64 UEFI.
        let status = (self.allocate)(1, 2, pages, &mut last);
        if status != 0 {
            return Err(status);
        }
        if last == 0 || !last.is_multiple_of(PAGE as u64) {
            return Err(INVALID_PARAMETER);
        }
        // SAFETY: AllocatePages just transferred exclusive ownership of these pages.
        unsafe { core::ptr::write_bytes(last as *mut u8, 0, bytes) };
        Ok(Dma {
            address: last as usize,
            bytes,
        })
    }

    fn map<'a>(&self, buf: &'a mut Dma) -> Result<(Map<'a>, usize), usize> {
        let mut len = buf.bytes;
        let (mut key, mut stride, mut rev) = (0, 0, 0);
        let status = (self.memory_map)(
            &mut len,
            buf.address as *mut u8,
            &mut key,
            &mut stride,
            &mut rev,
        );
        if status != 0 {
            return Err(status);
        }
        if len > buf.bytes || stride < 40 {
            return Err(INVALID_PARAMETER);
        }
        // SAFETY: Firmware filled this initialized, exclusive allocation, bounded by len.
        let bytes = unsafe { core::slice::from_raw_parts(buf.address as *const u8, len) };
        Ok((Map { bytes, stride }, key))
    }
}

type Run = extern "efiapi" fn(&mut Platform) -> !;

/// # Safety
/// Only the UEFI entry point may call this once, with its live image and system table.
pub unsafe fn enter(
    image: usize,
    table: usize,
    run: Run,
    managed: bool,
    slab_size: usize,
) -> usize {
    // SAFETY: The firmware ABI supplies a valid system table until ExitBootServices.
    let Some(sys) = (unsafe { (table as *const System).as_ref() }) else {
        return INVALID_PARAMETER;
    };
    if sys.header.signature != 0x5453_5953_2049_4249 {
        return INVALID_PARAMETER;
    }
    // SAFETY: Validated system table, still in boot services.
    let Some(bs) = (unsafe { sys.boot.as_ref() }) else {
        return INVALID_PARAMETER;
    };
    crate::RUNTIME.store(sys.runtime as usize, Ordering::Relaxed);
    // The boot manager arms the watchdog before it starts an image. Keep it
    // running until just before ExitBootServices, so that a firmware call
    // that never returns ends in a restart too. A platform without one is
    // where it was.
    let _ = (bs.watchdog)(WATCHDOG, WATCHDOG_CODE, 0, core::ptr::null());
    serial::init();
    serialln!("tinyrouter: UEFI");
    // SAFETY: UEFI supplies the active text console protocol if present.
    if let Some(console) = unsafe { sys.console.as_ref() } {
        let text = (*b"tinyrouter: UEFI boot\r\n\0").map(u16::from);
        (console.output)(console, text.as_ptr());
    }
    match prepare(sys, bs, image, run, managed, slab_size) {
        Err(status) => fail(Some(bs), status),
        Ok(never) => match never {},
    }
}

/// Startup failed. Returning would hand control to the boot manager, whose
/// next option may well be a network boot on the port facing the WAN.
/// Restart instead: a transient fault gets another attempt, a lasting one
/// repeats this message. Boot Services time the pause while they may still
/// be called. Without them the calibrated TSC does.
fn fail(bs: Option<&Boot>, status: usize) -> ! {
    serialln!("boot failed: {status:#x}; restarting in 30 s");
    match bs {
        Some(bs) => {
            (bs.stall)(30_000_000);
        }
        None => clock::Instant::delay_ms(30_000),
    }
    crate::reset()
}

fn prepare(
    sys: &System,
    bs: &Boot,
    image: usize,
    run: Run,
    managed: bool,
    slab_size: usize,
) -> Result<core::convert::Infallible, usize> {
    if sys.tables.is_null() || sys.count > 4096 {
        return Err(INVALID_PARAMETER);
    }
    // SAFETY: UEFI ConfigurationTable contains NumberOfTableEntries entries.
    let tables = unsafe { core::slice::from_raw_parts(sys.tables, sys.count) };
    let rsdp = [ACPI2, ACPI1]
        .iter()
        .find_map(|guid| tables.iter().find(|t| t.guid == *guid).map(|t| t.address))
        .unwrap_or(0);
    let random = entropy(bs)?;
    let boot_salt = *random.first_chunk().ok_or(INVALID_PARAMETER)?;
    let seed = *random.last_chunk().ok_or(INVALID_PARAMETER)?;
    let epoch = if managed {
        // SAFETY: Called prior to exiting services through the validated table.
        epoch(unsafe { sys.runtime.as_ref() }.ok_or(INVALID_PARAMETER)?)?
    } else {
        0
    };
    let mut slabs = [const { None }; 4];
    for slab in &mut slabs {
        *slab = Some(bs.pages(slab_size)?);
    }
    let stack = bs.pages(STACK_SIZE)?;
    let top = stack
        .address
        .checked_add(stack.bytes)
        .ok_or(INVALID_PARAMETER)?;
    let mut scratch = bs.pages(MAP_SIZE)?;
    let (map, _) = bs.map(&mut scratch)?;
    let topology = map.discover(rsdp).ok_or_else(|| {
        serialln!("ACPI tables unreadable: DMA remapping state unknown");
        INVALID_PARAMETER
    })?;
    if let Some((port, value)) = topology.reset {
        let register = 1 << 31 | u32::from(port) << 8 | u32::from(value);
        crate::ACPI_RESET.store(register, Ordering::Relaxed);
    }
    let freq = clock::calibrate(topology.pm, bs.stall).ok_or(INVALID_PARAMETER)?;
    serialln!(
        "rsdp={rsdp:#x} ecam={} pm={:?} hpet={:?} iommu={} tsc/ms={freq} epoch={epoch}",
        topology.pci.ecam(),
        topology.pm,
        topology.hpet,
        topology.remappers.count()
    );
    let mut platform = Platform {
        pci: topology.pci,
        epoch,
        boot_salt,
        seed,
        slabs,
    };
    // Nothing below can hang in the firmware but ExitBootServices itself,
    // which ends the watchdog when it succeeds. Disable it first all the
    // same: firmware that neglects to must not reset a running router.
    let disarmed = (bs.watchdog)(0, 0, 0, core::ptr::null());
    if disarmed != 0 {
        return Err(disarmed);
    }
    // After the first call to ExitBootServices, successful or not, only the
    // memory map services may be used (UEFI 2.10, 7.4.6): the firmware may
    // have shut the others down, Stall among them. A failure from here on
    // is therefore not returned to the caller.
    let mut status = INVALID_PARAMETER;
    for _ in 0..3 {
        let key = match bs.map(&mut scratch) {
            Ok((_, key)) => key,
            Err(error) => {
                status = error;
                break;
            }
        };
        match (bs.exit)(image, key) {
            INVALID_PARAMETER => continue,
            0 => {
                // SAFETY: Boot Services have exited; do not inherit interrupt delivery.
                unsafe { asm!("cli", "cld", options(nostack)) }
                if !topology.remappers.direct_dma() {
                    serialln!(
                        "HALT: active or invalid DMAR/IVRS; direct DMA unavailable; restarting in 30 s"
                    );
                    clock::Instant::delay_ms(30_000);
                    crate::reset();
                }
                // SAFETY: No more firmware calls. Keep the firmware's flat page tables
                // and old stack (containing Platform) reserved. Switch to our aligned
                // loader stack with Win64 shadow space, passing Platform in RCX.
                unsafe {
                    asm!("mov rsp, {top}", "sub rsp, 32", "call {run}", "ud2",
                        top = in(reg) top, run = in(reg) run, in("rcx") &mut platform,
                        options(noreturn));
                }
            }
            error => {
                status = error;
                break;
            }
        }
    }
    fail(None, status)
}
