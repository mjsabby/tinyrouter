#![forbid(unsafe_code)]

mod fat;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::{env, error::Error, process::Command};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const USAGE: &str = "cargo xtask config [DIR] | image [--config DIR] [--features bringup-diag] | test-qemu [--nic e1000|e1000e] [--features bringup-diag]";
const TEMPLATE: &str = "\
# Pin PCI order before connecting the uplink. First port is WAN.
# ports=52:54:00:00:00:01,52:54:00:00:00:02
lan=192.168.100.1
dns=1.1.1.1,9.9.9.9
dns6=2606:4700:4700::1111
dhcp4=true
dhcp6=true
ia_na=false
# Optional static fallbacks. Replace the documentation addresses before use.
# wan=192.0.2.2/24,192.0.2.1
# wan6=2001:db8:1::2,fe80::1
# prefix=2001:db8:2::/56
";

fn create(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(path)
}

fn config(dir: &Path) -> Result<()> {
    let mut key = [0; 32];
    File::open("/dev/urandom")?.read_exact(&mut key)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)?;
    let mut psk = create(&dir.join("mgmt.key"))?;
    psk.write_all(&key)?;
    psk.sync_all()?;
    let mut settings = create(&dir.join("router.conf"))?;
    settings.write_all(TEMPLATE.as_bytes())?;
    settings.sync_all()?;
    File::open(dir)?.sync_all()?;
    println!("Created {}/router.conf and private mgmt.key", dir.display());
    Ok(())
}

fn publish(path: &Path, write: impl FnOnce(&mut File) -> std::io::Result<()>) -> Result<()> {
    let temp = path.with_added_extension(format!("new.{}", std::process::id()));
    let mut file = create(&temp)?;
    if let Err(error) = write(&mut file)
        .and_then(|_| file.sync_all())
        .and_then(|_| fs::rename(&temp, path))
    {
        let _ = fs::remove_file(&temp);
        return Err(error.into());
    }
    File::open(path.parent().ok_or("output directory missing")?)?.sync_all()?;
    Ok(())
}

fn image(dir: Option<PathBuf>, diagnostics: bool) -> Result<()> {
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo.arg("efi");
    let target = if let Some(path) = dir {
        let dir = path.canonicalize()?;
        let key = dir.join("mgmt.key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if [dir.as_path(), key.as_path()].iter().any(|p| {
                p.metadata()
                    .is_ok_and(|m| m.permissions().mode() & 0o077 != 0)
            }) {
                return Err("config directory and PSK must be private (0700/0600)".into());
            }
        }
        let bytes = fs::read(key)?;
        if bytes.len() != 32 || bytes.iter().all(|&x| x == 0) {
            return Err("mgmt.key must contain 32 random bytes".into());
        }
        let text = fs::read_to_string(dir.join("router.conf"))?;
        let config = router::Config::parse(&text).ok_or("invalid router.conf")?;
        config.validate()?;
        // Without a pinned port list the number of LANs is found at boot.
        if let Some((ports, reason)) = (3..=router::MAX_PORTS)
            .find_map(|ports| Some((ports, config.validate_for(ports).err()?)))
            .filter(|_| config.ports[0].is_none())
        {
            eprintln!("warning: with {ports} supported NICs this image stops at boot: {reason}");
        }
        // Never put a configured binary or its intermediate objects in the
        // public build tree, nor in a build directory configured elsewhere:
        // an inherited build.build-dir would otherwise receive a copy of
        // the binary, and with it the key.
        let build = dir.join("build");
        cargo
            .env("TINYROUTER_CONFIG", &dir)
            .env("CARGO_BUILD_BUILD_DIR", &build)
            .args(["--features", "configured"]);
        build
    } else {
        env::var_os("CARGO_TARGET_DIR").map_or_else(|| PathBuf::from("target"), PathBuf::from)
    };
    if diagnostics {
        cargo.args(["--features", "bringup-diag"]);
    }
    if !cargo.arg("--target-dir").arg(&target).status()?.success() {
        return Err("EFI build failed".into());
    }
    let binary = fs::read(target.join("x86_64-unknown-uefi/release/boot.efi"))?;
    let esp = target.join("EFI/BOOT");
    fs::create_dir_all(&esp)?;
    publish(&esp.join("BOOTX64.EFI"), |file| file.write_all(&binary))?;
    let output = target.join("tinyrouter.img");
    publish(&output, |file| fat::write(file, &binary))?;
    println!("{}", output.display());
    Ok(())
}

fn main() -> Result<()> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .ok_or("missing workspace")?;
    env::set_current_dir(root)?;
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("config") => {
            let dir = args.next().unwrap_or_else(|| "config".into());
            if args.next().is_some() {
                return Err(USAGE.into());
            }
            config(Path::new(&dir))?;
        }
        Some("image") => {
            let mut dir = None;
            let mut diag = false;
            while let Some(flag) = args.next() {
                match flag.as_str() {
                    "--config" if dir.is_none() => {
                        dir = Some(PathBuf::from(args.next().ok_or(USAGE)?))
                    }
                    "--features" if args.next().as_deref() == Some("bringup-diag") => diag = true,
                    _ => return Err(USAGE.into()),
                }
            }
            image(dir, diag)?;
        }
        Some("test-qemu") => {
            if !Command::new("python3")
                .arg("-I")
                .arg("tests/qemu/test.py")
                .args(args)
                .status()?
                .success()
            {
                return Err("QEMU verification failed".into());
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}
