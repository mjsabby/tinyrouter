#![cfg_attr(target_os = "uefi", no_std, no_main)]
#![forbid(unsafe_code)]

#[cfg(not(target_os = "uefi"))]
fn main() {
    eprintln!("Build for x86_64-unknown-uefi with cargo efi");
}

#[cfg(target_os = "uefi")]
mod firmware {
    use drivers::{Chip, Nic, NicDriver};
    use hal::{Instant, Platform, serial, serialln};
    use router::{Config, MAX_PORTS, PacketBuf, RouterEngine};

    hal::entry!(start, cfg!(feature = "configured"), drivers::SLAB_SIZE);

    #[panic_handler]
    fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
        hal::panic(info)
    }

    /// Nothing can be routed like this. A fault that was transient (a NIC
    /// that did not initialize, a port that enumerated late) may be gone on
    /// the next attempt, and nobody may be near to power-cycle the box, so
    /// start over after a pause. A lasting fault repeats its message.
    fn stop(reason: &str) -> ! {
        serialln!("HALT: {reason}; restarting in 30 s");
        Instant::delay_ms(30_000);
        hal::reset()
    }

    extern "efiapi" fn start(platform: &mut Platform) -> ! {
        serialln!("ExitBootServices OK");
        let mut ports = [const { None }; MAX_PORTS];
        let mut count = 0usize;
        for dev in platform.pci.by_ref() {
            #[cfg(feature = "bringup-diag")]
            serialln!(
                "PCI {:04x}:{:02x}:{:02x}.{} {:04x}:{:04x} bars={:08x?}",
                dev.segment,
                dev.bus,
                dev.slot,
                dev.function,
                dev.vendor,
                dev.device,
                dev.bars()
            );
            let Some(chip) = Chip::detect(&dev) else {
                continue;
            };
            let Some(slab) = platform.slabs.get_mut(count).and_then(Option::take) else {
                stop("unexpected extra NIC");
            };
            serialln!(
                "port {count} {} {:02x}:{:02x}.{} {chip:?}",
                if count == 0 { "WAN" } else { "LAN" },
                dev.bus,
                dev.slot,
                dev.function
            );
            let nic = Nic::attach(dev, slab).unwrap_or_else(|error| stop(error));
            serialln!("mac={:02x?} link={}", nic.mac_addr(), nic.link_up());
            let Some(slot) = ports.get_mut(count) else {
                stop("too many ports")
            };
            *slot = Some(nic);
            count = count.saturating_add(1);
        }
        let cfg = configuration(platform);
        match ports {
            [Some(a), Some(b), None, None] => route(&mut [a, b], cfg),
            [Some(a), Some(b), Some(c), None] => route(&mut [a, b, c], cfg),
            [Some(a), Some(b), Some(c), Some(d)] => route(&mut [a, b, c, d], cfg),
            _ => stop("need WAN and LAN; refusing partial topology"),
        }
    }

    #[cfg(feature = "configured")]
    fn configuration(platform: &Platform) -> Config {
        let mut cfg = Config::parse(include_str!(concat!(
            env!("TINYROUTER_CONFIG"),
            "/router.conf"
        )))
        .unwrap_or_else(|| stop("bad router.conf"));
        cfg.key = Some(*include_bytes!(concat!(
            env!("TINYROUTER_CONFIG"),
            "/mgmt.key"
        )));
        cfg.epoch = platform.epoch;
        cfg.boot_salt = platform.boot_salt;
        cfg.seed = platform.seed;
        cfg
    }

    #[cfg(not(feature = "configured"))]
    fn configuration(platform: &Platform) -> Config {
        Config {
            seed: platform.seed,
            ..Config::default()
        }
    }

    struct Console {
        command: [u8; 64],
        used: usize,
        reply: [u8; 1200],
        cursor: usize,
        length: usize,
    }

    impl Console {
        fn poll(&mut self, engine: &mut RouterEngine) {
            if self.cursor < self.length {
                if let Some(&b) = self.reply.get(self.cursor)
                    && serial::try_write(b)
                {
                    self.cursor = self.cursor.saturating_add(1);
                }
                return;
            }
            let Some(b) = serial::read() else { return };
            match b {
                b'\r' | b'\n' => {
                    if let Some(cmd) = self
                        .command
                        .get(..self.used)
                        .and_then(|b| core::str::from_utf8(b).ok())
                        && !cmd.is_empty()
                    {
                        self.length = engine.serial(cmd, &mut self.reply);
                        self.cursor = 0;
                    }
                    self.used = 0;
                }
                8 | 127 => self.used = self.used.saturating_sub(1),
                _ => {
                    if let Some(slot) = self.command.get_mut(self.used) {
                        *slot = b;
                    }
                    self.used = self.used.saturating_add(1);
                }
            }
        }
    }

    #[inline(never)]
    fn route(nics: &mut [Nic], cfg: Config) -> ! {
        let mut engine = RouterEngine::new();
        if let Err(error) = engine.start(cfg, nics, Instant::now_ms()) {
            stop(error);
        }
        let mut console = Console {
            command: [0; 64],
            used: 0,
            reply: [0; 1200],
            cursor: 0,
            length: 0,
        };
        serialln!("router ready: ports={} epoch={}", nics.len(), cfg.epoch);
        let mut count = 0u32;
        let mut pkt = PacketBuf::EMPTY;
        loop {
            engine.poll_with_buffer(nics, Instant::now_ms(), &mut pkt);
            count = count.wrapping_add(1);
            if count & 1023 == 0 {
                console.poll(&mut engine);
            }
            if engine.reboot_requested() {
                Instant::delay_ms(100);
                hal::reset()
            }
        }
    }
}
