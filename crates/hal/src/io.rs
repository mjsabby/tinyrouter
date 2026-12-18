use core::arch::asm;

macro_rules! port {
    ($get:ident, $set:ident, $ty:ty, $reg:tt) => {
        #[inline]
        pub(crate) fn $get(port: u16) -> $ty {
            let value: $ty;
            // SAFETY: Private to the CPL0 HAL; callers select the port's actual width.
            unsafe {
                asm!(concat!("in ", $reg, ", dx"), in("dx") port, out($reg) value, options(nostack, preserves_flags));
            }
            value
        }
        #[inline]
        pub(crate) fn $set(port: u16, value: $ty) {
            // SAFETY: Private to the CPL0 HAL; callers select the port's actual width.
            unsafe {
                asm!(concat!("out dx, ", $reg), in("dx") port, in($reg) value, options(nostack, preserves_flags));
            }
        }
    };
}

port!(in8, out8, u8, "al");
port!(in16, out16, u16, "ax");
port!(in32, out32, u32, "eax");
