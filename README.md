# tinyrouter

This is an x86-64 UEFI application, not a Linux program. It enumerates NICs,
exits Boot Services, and polls a single RX/TX queue per NIC on one CPU. There
is no kernel, allocator, interrupt handler, USB stack, local TCP endpoint, DNS
resolver, or NAT66. The firmware uses only Rust `core`, compiler support and
the local `boot`, `hal`, `drivers` and `router` crates. Cargo is offline by
default. No downloaded drivers, firmware blobs, build scripts or registry
crates are linked.

**Deployment status:** QEMU's `e1000` (82540EM, `8086:100e`) and `e1000e`
(82574L, `8086:10d3`) are exercised under OVMF using legacy descriptors. The
physical Realtek and Intel paths need qualification on each board and NIC
revision. Do not put this image on a critical link before that qualification
and independent review of the management cryptography and hardware boundary.

## Build

Use a trusted Rust 1.100.1 toolchain with `x86_64-unknown-uefi` installed.
The workspace pins that version, edition 2024, Clippy and rustfmt. Rustup
may provision missing toolchain components even when Cargo is offline.
The image builder and tests target Linux hosts.

```sh
cargo test --locked
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p boot --target x86_64-unknown-uefi --release -- -D warnings
cargo fmt --all --check
cargo tree --locked -p boot --target x86_64-unknown-uefi
cargo xtask image
```

`cargo efi` builds only `target/x86_64-unknown-uefi/release/boot.efi`.
`cargo xtask image` also writes `target/EFI/BOOT/BOOTX64.EFI` and
`target/tinyrouter.img`, a 66 MiB GPT disk with a 64 MiB FAT32 EFI system
partition. Primary and backup GPTs are at the ends of the image. If copying
to a larger disk, relocate the backup GPT to the end of that medium or
install the EFI file into an existing ESP instead. This default image has
**network management disabled**.
The FAT writer requires neither root nor external disk tools.

For a configured appliance:

```sh
cargo xtask config config
# Edit config/router.conf. Keep config/ private.
cargo xtask image --config config
cargo build --locked --release -p mgmt-cli
```

`config` creates a new 0700 directory and 32 random bytes in `mgmt.key`
(0600, binary, not hex). It refuses to overwrite an existing directory.
Configured outputs go under `config/build/` instead of `target/`.
**The disk image, EFI binary and compiler intermediates contain the PSK.**
Protect all of them, use a different key per appliance, and never commit or
publish them. The image is unsigned; sign the EFI application with your own
trusted tooling and policy if using Secure Boot. Verify the final image and
the boot medium independently.

## Interfaces and policy

The first supported function in PCI scan order is WAN. The next one to
three are routed, trusted LANs (not bridged or isolated from one another).
Match COM1's BDF and MAC output to labels **before connecting an uplink**.
Set `ports` to the exact ordered list of NIC MACs before deployment. A
missing, added or reordered port then stops startup. Without `ports`, the
scan order alone determines the roles and a hardware change may reverse them.
The first LAN defaults to `192.168.100.1/24`; subsequent LANs increment
the subnet. Each serves `.100` through `.199` excluding its own address.
`router.conf` accepts one `key=value` per line and `#` comment lines:

```ini
ports=52:54:00:00:00:01,52:54:00:00:00:02
lan=192.168.100.1
dns=1.1.1.1,9.9.9.9
dns6=2606:4700:4700::1111
dhcp4=true
dhcp6=true
ia_na=false
# Optional static fallbacks; replace the documentation networks.
# wan=192.0.2.2/24,192.0.2.1
# wan6=2001:db8:1::2,fe80::1
# prefix=2001:db8:2::/56
```

WAN uses DHCPv4, IPv6 router discovery/SLAAC and DHCPv6 prefix delegation;
`ia_na` additionally requests a WAN address. The WAN IPv6 link is a /64.
Set `dhcp4` or `dhcp6` false to suppress that DHCP client. LANs use successive
/64s of the delegation with router host ID 1; a /64 provides just one LAN.
The upstream router must route the delegated or static prefix here.

The WAN link is not trusted further than these protocols require:

- Transaction IDs come from boot entropy. DHCPv6 is heard only from a
  link-local server or relay, on the WAN's link-local address, and only
  in answer to an exchange the router has opened.
- DHCPv4 offers are checked for unusable addresses, subnet masks, gateways
  and lease lifetimes before selecting a server. Selection preserves the
  live fallback until a usable ACK arrives. A renewal is answered at the
  leased address and cannot move it.
  With a static `wan=` beside `dhcp4=true`, only broadcast replies are
  accepted, so the server or relay must honor the broadcast flag. Set
  `dhcp4=false` or `dhcp6=false` where no server is expected.
- No lease or delegation is trusted for more than seven days without the
  server confirming it. The static values then return.
- One discovered default router is kept until it expires or withdraws.
  Its advertisements cannot cut the remaining lifetime of the WAN address
  below two hours, and no WAN address is accepted inside a LAN prefix.
- IPv6 for the delegated or configured prefix never leaves by the WAN,
  and nothing arriving there is accepted in its name. That covers a LAN
  /64 whose port has no link or whose router address is not usable yet,
  every still-valid /64 a LAN has given up, and the part no LAN uses,
  which is discarded. The same protection applies to connected WAN routes
  and addresses obtained through SLAAC or IA_NA.
- A withdrawn LAN /64 remains protected and is advertised with zero
  lifetimes for one day, the maximum valid lifetime advertised to hosts.
  Each LAN remembers 32 prefixes, including its active prefix and a
  reserved configured fallback. When all slots are occupied, another
  prefix is refused until a retired entry expires. Existing prefixes can
  still be renewed or reactivated, and lease expiry can always withdraw
  the active prefix and restore the fallback.
- A duplicate-address conflict is probed again every minute.

Only basic untagged Ethernet, ARP, IPv4/IPv6, ICMP, TCP, UDP and the
documented control protocols are supported. IPv4 options, IPv4 fragments
and IPv6 extension headers (including fragments) are not forwarded. The
router does not reassemble or fragment packets. MTU is 1500. Local TCP is
silent; translated return traffic and explicit forwards go to LAN hosts,
never to a local TCP stack. NAT44 gives a LAN socket one public port across
peers but restricts replies to active remote endpoints. Both families
deny new WAN flows by default and check quoted flows in related ICMP
errors, including path MTU reports. Echo replies and ICMP errors are each
limited to 160 a second per ingress port.

Each family has 16,384 state slots, placed by a hash keyed at boot, with
bounded probing. New inbound flows together can hold at most a quarter of
them, one remote network (an IPv4 /24 or IPv6 /48) a quarter of that, and
each LAN host a quarter of the table. A LAN host is counted by its
Ethernet address, whatever addresses it sends from. Unanswered inbound
flows expire after 10 seconds. A flow's lifetime runs from the last packet
of its LAN host: traffic from the WAN is delivered while the flow lives
but does not prolong it, so a remote peer cannot hold state open by
itself. When a share or a probe window is full, the least recently active
flow that is not established gives way. Established flows in use are never
displaced; with only those left, new traffic is dropped. One whose LAN
host has been silent for 30 seconds can be reclaimed, but only by a share
that is spent: the inbound quarter takes any such inbound flow, a remote
network only one of its own, and a LAN host only one from the same LAN
address.

A TCP flow is established once the initiator acknowledges the responder's
SYN, stops counting as established when the LAN host sends FIN, and closes
when both sides have sent FIN. A closed flow lingers for 30 seconds,
whoever keeps sending. A SYN after closure needs fresh admission and is
charged to its new initiator. The LAN host is believed about its own
connection; a reset or FIN from the WAN counts only if its sequence number
fits what the LAN host has acknowledged. Queues, neighbor caches,
unresolved packets and DHCP pools are also bounded.

## Management

COM1 uses 115200 8N1. Commands are `if`, `stats`, `perf`, `routes`, `arp`, `ndp`,
`rules` and `reboot`. Neighbor and rule output accept a row offset. The console
is physically trusted. There is no password prompt or serial rule editor.

For UDP/51800 on a LAN address:

```sh
target/release/mgmt-cli config/mgmt.key 192.168.100.1 PING
target/release/mgmt-cli config/mgmt.key 192.168.100.1 STATS
target/release/mgmt-cli config/mgmt.key 192.168.100.1 SHOW_TABLES perf
target/release/mgmt-cli config/mgmt.key 192.168.100.1 SHOW_TABLES ndp 0
target/release/mgmt-cli config/mgmt.key 192.168.100.1 ADD_PORT_FWD TCP 443 192.168.100.25 8443
target/release/mgmt-cli config/mgmt.key 192.168.100.1 DEL_PORT_FWD TCP 443 192.168.100.25 8443
target/release/mgmt-cli config/mgmt.key 192.168.100.1 ADD_PORT_FWD TCP 443 2001:db8:2::25 443
target/release/mgmt-cli config/mgmt.key 192.168.100.1 SHOW_TABLES rules
```

The address can also be IPv6 (e.g. `fe80::1%eth0` with the appropriate
address and Linux scope). `SHOW_TABLES` accepts `arp`, `ndp`, `routes`,
`flows`, `perf` or `rules`. Advance by 10 for the next neighbor or rule page.
`perf` reports [cumulative forwarding counters](PERFORMANCE.md#counters)
without scanning the flow tables.
`REBOOT` resets the appliance. Rules are volatile.
Use `TCP` or `UDP`, the external port, LAN host and LAN port. IPv4 reserves
ports 49152-65535 for translations; IPv6 requires identical port numbers
and installs an allow rule without translation.

Commands use version 1, a little-endian 64-bit nonce, ciphertext and a
16-byte RFC 8439 Poly1305 tag. The first nine bytes are authenticated data.
ChaCha20's 96-bit nonce prefixes the wire nonce with the LE32 direction
(request 0, response 1). Commands must use an issued nonce strictly above
the last accepted one. The upper 32 bits are a UEFI NVRAM boot counter;
the controller increments and verifies it before exiting Boot Services.

The CLI first reserves a nonce in two authenticated exchanges (version
2). They carry only public metadata, never a command, and their tags use
empty plaintext. The session key is `HChaCha20(PSK, boot_salt)`, and each
challenge has its own, `HChaCha20(session key, challenge)`.

1. HELLO: the client sends the reserved all-ones nonce and a fresh 16-byte
   challenge, authenticated under `HChaCha20(PSK, challenge)` with domain 2.
2. Quote: the router returns its issue counter and its 16-byte boot salt,
   authenticated together with the challenge under the challenge's key
   with domain 4. This changes nothing in the router.
3. Claim: the client returns the quoted counter and its challenge under
   the challenge's key with domain 2.
4. Grant: for a claim that names the counter's present value, the router
   issues the next nonce and returns it with the boot salt, authenticated
   together with the challenge under the session key with domain 3.

A HELLO says nothing about when it was made and can be replayed for ever,
but it only earns a quote. Granting moves the counter, so a claim is good
once, and a replay of either reserves nothing and takes nothing from
anyone else. The session key also protects version 1 traffic. A fresh boot
salt prevents reuse even if NVRAM is cleared. No counter file or manual
epoch entry is needed. Serialize commands; a newer command arriving first
invalidates older outstanding nonces, and of two CLIs holding the same
quote one has to ask again. An issued nonce lapses after four seconds, so
a command held back in transit cannot be delivered later. The CLI starts
over up to three times, a second apart, when an answer is lost or its
claim comes second. Never resume an appliance from a memory snapshot; that
can roll back both salt and counter. This is a project-specific protocol,
not an audited standard.

## Verification and hardware bring-up

See the [forwarding performance tracker](PERFORMANCE.md) for the throughput
target, optimization work and physical measurement procedure.

`cargo xtask test-qemu` runs the full suite with two `e1000` NICs and then
two `e1000e` NICs. Use `cargo xtask test-qemu --nic e1000e` or `--nic e1000`
to select one model. The host needs Python 3's standard library,
`qemu-system-x86_64` with the Intel IOMMU model, and a matched pair of OVMF
code/variables files. Set `QEMU`, `QEMU_DATA`, `OVMF_CODE` and `OVMF_VARS` to
override host paths. It uses TCG, two private socket pairs and simulated
Ethernet peers, not TAP, host routing, root or the Internet. It boots the
generated FAT image, checks ping, UDP peer filtering and HTTP over both
families, checks TCP reuse authorization and local TCP silence, exercises
COM1 and the real UDP CLI, then boots again with legacy PCI and the same
NVRAM to check replay rejection. A final boot with a malformed IVRS table
checks that startup is refused and the machine resets after 30 seconds.
`cargo xtask test-qemu --features bringup-diag` also checks serial traces.

`cargo test --locked` replays, in `crates/router/src/tests/hardening.rs`,
each attack an adversarial review found, runs the real CLI against the
engine over a loopback socket, and runs a short pass of the fuzzer in
`tests/fuzz.rs`. That fuzzer asserts that WAN input alone never
creates state or reaches a LAN, that a LAN host receives only what it
asked for, and that every frame sent is well formed. For a long run:

```sh
FUZZ_ITERS=4000000 FUZZ_SEEDS=6 cargo test --locked --release -p router fuzz
```

Failure handling: QEMU exercises the malformed-remapper startup rejection
and its delayed reset. Physical-machine recovery remains unqualified.

- A panic prints to COM1 and restarts the machine after five seconds.
- A startup stop (`HALT:`) or a failure before or in ExitBootServices
  restarts it after 30 seconds. Control never returns to the boot manager,
  whose next option could be a network boot on the WAN. Disable network
  boot in firmware setup all the same.
- The UEFI watchdog stays armed, at two minutes, until just before
  ExitBootServices. A firmware call that never returns during startup
  therefore ends in a restart as well.
- A restart tries the ACPI reset register, port 0xCF9, the keyboard
  controller, UEFI ResetSystem and finally a triple fault.
- A port whose controller fails to restart is retried every 5 to 60
  seconds instead of staying offline. A link that keeps dropping with
  frames queued gets its restarts at the same intervals, and the port
  stays down in between: each restart holds up every port while it runs.
- Once the router runs there is still no hardware watchdog and no
  exception handler of its own. A hang or a CPU exception is not
  recovered.

1. Use a spare isolated machine with x86-64 UEFI, stable TSC, COM1 and
   two supported NICs. Confirm identity-mapped coherent DMA below 4 GiB,
   firmware UC mappings for PCI MMIO and no active remapping of DMA
   addresses. The HAL retains UEFI page tables, not UEFI services. An
   unreadable ACPI table set or active/invalid DMAR/IVRS causes a delayed
   restart before the router enables NIC bus mastering. There is no IOMMU
   isolation.
   Every image requires EFI RNG or RDSEED/RDRAND; configured images also
   require writable UEFI variables.
2. Build `cargo xtask image --config config --features bringup-diag`.
   Boot the raw image on disposable media with the production WAN
   disconnected. Check the watchdog/UEFI banner, TSC rate, exit success,
   PCI IDs, BARs, MACs, link state and `router ready`. Realtek MAC revision
   IDs select the PHY transport and queue settings. Unknown and DASH-managed
   revisions (8168DP/EP, 8125BP) are refused. No vendor PHY patches are loaded.
3. Validate each NIC revision separately: negotiate all required speeds,
   bring links down and up, check multicast NS/NA, router discovery,
   duplicate addresses, DHCP renewal/rebind/expiry and upstream prefix
   routing. Compare both ports' raw RX headers with an independent capture.
4. Exercise IPv4 NAT and native IPv6 in both directions. Check unsolicited
   WAN drops, local TCP silence, TTL/hop-limit errors, path MTU, ring wrap,
   table saturation, sustained bidirectional load, idle wake-up and reset.
   Check ASPM and EEE remain disabled on I225/I226.
5. Verify encrypted management only on LAN, replay rejection after a
   power cycle, console fallback and a recovery procedure. Check that
   `reboot` restarts this board, and that pulling a cable under load and
   reconnecting it brings the port back. Remove
   `bringup-diag` before deployment: synchronous UART tracing exposes
   header bytes and reduces throughput.

Register references: Linux 7.3.8 `drivers/net/ethernet/realtek/r8169_main.c`
and `intel/igc/{igc_regs.h,igc_base.h,igc_defines.h,igc_main.c,igc_i225.c}`,
plus Intel's [public igc base definitions](https://github.com/DPDK/dpdk/blob/v23.11/drivers/net/igc/base/igc_regs.h).
[Intel restricts datasheet 596659](https://community.intel.com/t/i225-i226-datasheet-and-reference/136915);
the direct datasheet comparison and real-card qualification remain open.
