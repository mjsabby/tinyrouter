use crate::io::{in8, out8};
use core::fmt::{self, Write};

const COM: u16 = 0x3f8;

pub(crate) fn init() {
    out8(COM + 1, 0);
    out8(COM + 3, 0x80);
    out8(COM, 1);
    out8(COM + 1, 0);
    out8(COM + 3, 3);
    out8(COM + 2, 7);
    out8(COM + 4, 3);
}

pub fn read() -> Option<u8> {
    let status = in8(COM + 5);
    (status != 0xff && status & 1 != 0).then(|| in8(COM))
}

pub fn try_write(b: u8) -> bool {
    if in8(COM + 5) & 0x20 == 0 {
        return false;
    }
    out8(COM, b);
    true
}

struct Console;

impl Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for b in s.bytes() {
            if b == b'\n' {
                self.write_str("\r")?;
            }
            if !(0..100_000).any(|_| try_write(b)) {
                return Err(fmt::Error);
            }
        }
        Ok(())
    }
}

/// Bounded synchronous output for startup and panic only.
pub fn log(args: fmt::Arguments<'_>) {
    let _ = Console.write_fmt(args);
}

#[macro_export]
macro_rules! serialln {
    ($($arg:tt)*) => {
        $crate::serial::log(format_args!("{}\n", format_args!($($arg)*)))
    };
}
