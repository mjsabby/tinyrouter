//! A fixed 64 MiB FAT32 ESP. No loop device, mount, formatting utility or root.
use std::fs::File;
use std::io::{Error, ErrorKind, Result, Seek, SeekFrom, Write};

const START: u32 = 2048;
const SECTORS: u32 = 131072;
const DISK: u32 = SECTORS + 2 * START;
const RESERVED: u32 = 32;
const FAT: u32 = 1024;
const DATA: u32 = RESERVED + 2 * FAT;
const CLUSTERS: u32 = SECTORS - DATA;
const END: u32 = 0x0fff_ffff;
const LABEL: &[u8; 11] = b"TINYROUTER ";
const _: () = assert!(CLUSTERS >= 65525 && FAT * 128 >= CLUSTERS + 2);

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn partition(file: &mut File) -> Result<()> {
    file.set_len(offset(DISK))?;
    let mut mbr = [0; 512];
    mbr[446..454].copy_from_slice(&[0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff]);
    mbr[454..458].copy_from_slice(&1u32.to_le_bytes());
    mbr[458..462].copy_from_slice(&(DISK - 1).to_le_bytes());
    mbr[510..].copy_from_slice(&[0x55, 0xaa]);
    file.write_all(&mbr)?;
    let mut entries = [0; 128 * 128];
    entries[..16].copy_from_slice(&[
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
    ]);
    entries[16..32].copy_from_slice(&[
        0xe0, 0x23, 0x13, 0x75, 0xab, 0x86, 0xc5, 0x48, 0xb4, 0x4a, 0xfd, 0x9c, 0x8a, 0x2c, 0xf0,
        0x2c,
    ]);
    entries[32..40].copy_from_slice(&u64::from(START).to_le_bytes());
    entries[40..48].copy_from_slice(&u64::from(START + SECTORS - 1).to_le_bytes());
    entries[56..62].copy_from_slice(b"E\0S\0P\0");
    let table_crc = crc32(&entries);
    for (here, other, array) in [(1, DISK - 1, 2), (DISK - 1, 1, DISK - 33)] {
        let mut h = [0; 512];
        h[..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x10000u32.to_le_bytes());
        h[12] = 92;
        h[24..32].copy_from_slice(&u64::from(here).to_le_bytes());
        h[32..40].copy_from_slice(&u64::from(other).to_le_bytes());
        h[40] = 34;
        h[48..56].copy_from_slice(&u64::from(DISK - 34).to_le_bytes());
        h[56..72].copy_from_slice(&[
            0x88, 0x25, 0x25, 0x1c, 0xe1, 0xbe, 0xab, 0x4c, 0x94, 0x26, 0x2d, 0xb1, 0x48, 0xce,
            0x8d, 0x71,
        ]);
        h[72..80].copy_from_slice(&u64::from(array).to_le_bytes());
        h[80] = 128;
        h[84] = 128;
        h[88..92].copy_from_slice(&table_crc.to_le_bytes());
        let crc = crc32(&h[..92]);
        h[16..20].copy_from_slice(&crc.to_le_bytes());
        file.seek(SeekFrom::Start(offset(here)))?;
        file.write_all(&h)?;
        file.seek(SeekFrom::Start(offset(array)))?;
        file.write_all(&entries)?;
    }
    Ok(())
}

fn offset(lba: u32) -> u64 {
    u64::from(lba) << 9
}

fn directory(name: &[u8; 11], kind: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut d = [0; 32];
    d[..11].copy_from_slice(name);
    d[11] = kind;
    d[16] = 0x21; // FAT date: 1980-01-01
    d[18] = 0x21;
    d[24] = 0x21;
    d[26..28].copy_from_slice(&cluster.to_le_bytes());
    d[28..].copy_from_slice(&size.to_le_bytes());
    d
}

fn bpb() -> [u8; 512] {
    let mut b = [0; 512];
    b[..11].copy_from_slice(b"\xeb\x58\x90TINYROUT");
    b[11..13].copy_from_slice(&512u16.to_le_bytes());
    b[13] = 1;
    b[14] = RESERVED as u8;
    b[16] = 2;
    b[21] = 0xf8;
    b[24] = 63;
    b[26] = 255;
    b[28..32].copy_from_slice(&START.to_le_bytes());
    b[32..36].copy_from_slice(&SECTORS.to_le_bytes());
    b[36..40].copy_from_slice(&FAT.to_le_bytes());
    b[44] = 2; // root cluster
    b[48] = 1;
    b[50] = 6;
    b[64] = 0x80;
    b[66] = 0x29;
    b[67..71].copy_from_slice(b"ROUT");
    b[71..82].copy_from_slice(LABEL);
    b[82..90].copy_from_slice(b"FAT32   ");
    b[510..].copy_from_slice(&[0x55, 0xaa]);
    b
}

pub fn write(file: &mut File, efi: &[u8]) -> Result<()> {
    let invalid = || Error::new(ErrorKind::InvalidInput, "EFI image does not fit the ESP");
    let size = u32::try_from(efi.len()).map_err(|_| invalid())?;
    let count = size.div_ceil(512);
    if !(1..=CLUSTERS - 3).contains(&count) || !efi.starts_with(b"MZ") {
        return Err(invalid());
    }
    let next = count.checked_add(5).ok_or_else(invalid)?;
    let free = CLUSTERS
        .checked_sub(3)
        .and_then(|n| n.checked_sub(count))
        .ok_or_else(invalid)?;
    partition(file)?;

    let mut info = [0; 512];
    info[..4].copy_from_slice(b"RRaA");
    info[484..488].copy_from_slice(b"rrAa");
    info[488..492].copy_from_slice(&free.to_le_bytes());
    let hint = if free == 0 { u32::MAX } else { next };
    info[492..496].copy_from_slice(&hint.to_le_bytes());
    info[510..].copy_from_slice(&[0x55, 0xaa]);
    for sector in [START, START + 6] {
        file.seek(SeekFrom::Start(offset(sector)))?;
        file.write_all(&bpb())?;
        file.write_all(&info)?;
    }
    for sector in [START + RESERVED, START + RESERVED + FAT] {
        file.seek(SeekFrom::Start(offset(sector)))?;
        for value in [0x0fff_fff8, END, END, END, END] {
            file.write_all(&value.to_le_bytes())?;
        }
        for cluster in 5..next {
            let link = cluster.saturating_add(1);
            file.write_all(&(if link == next { END } else { link }).to_le_bytes())?;
        }
    }
    file.seek(SeekFrom::Start(offset(START + DATA)))?;
    file.write_all(&directory(LABEL, 8, 0, 0))?;
    file.write_all(&directory(b"EFI        ", 16, 3, 0))?;
    for (lba, current, parent, child) in [
        (START + DATA + 1, 3, 0, directory(b"BOOT       ", 16, 4, 0)),
        (
            START + DATA + 2,
            4,
            3,
            directory(b"BOOTX64 EFI", 32, 5, size),
        ),
    ] {
        file.seek(SeekFrom::Start(offset(lba)))?;
        file.write_all(&directory(b".          ", 16, current, 0))?;
        file.write_all(&directory(b"..         ", 16, parent, 0))?;
        file.write_all(&child)?;
    }
    file.seek(SeekFrom::Start(offset(START + DATA + 3)))?;
    file.write_all(efi)
}
