# Bare-Metal UEFI Rust Dual-Stack Router — Agent Implementation Specification

## 1\. Mission \& Non-Negotiable Constraints

Build a standalone, bare-metal IPv4/IPv6 network router in Rust targeting `x86\_64-unknown-uefi`. There is **no OS kernel** (no Linux, no libc, no threads). The binary boots via UEFI, captures hardware topology, calls `ExitBootServices()`, and runs a deterministic, single-core, busy-polling packet forwarding loop.

### Hard Rules

1. **`#!\[no\_std]` Everywhere (except host unit tests):** Core routing, NAT, firewall, NDP, DHCP, and packet parsing MUST compile with `no\_std` and zero heap allocation on the hot packet path.
2. **NO Local TCP Stack:** Any TCP packet whose destination IP matches one of the router's own IPv4 or IPv6 addresses MUST be **silently dropped**. Do NOT import a TCP state machine (e.g., do not enable `smoltcp` TCP). TCP packets *transiting* the router between LAN and WAN MUST be forwarded and tracked in the NAT44 / stateful IPv6 firewall tables.
3. **Polling Only (Zero Hardware Interrupts):** Do NOT implement APIC, IOAPIC, or MSI-X interrupt handlers. Poll NIC RX/TX descriptor rings in a tight DPDK-style busy loop.
4. **No USB Stack:** Remote management uses authenticated UDP over LAN (IPv4 \& IPv6) plus a 16550 UART serial console fallback.
5. **Memory Safety Boundaries:** Isolate all `unsafe` code (MMIO, DMA rings, PCIe config space, port I/O, page tables) inside `crates/hal` and `crates/drivers`. The `crates/router` crate MUST have `#!\[forbid(unsafe\_code)]`.
6. **Hardware Targets:**

   * Primary real hardware: **Intel I226-V** (`igc`-class) and **Realtek PCIe** (`RTL8111/8168` 1GbE and `RTL8125` 2.5GbE).
   * CI / Emulator target: **Intel e1000** (`0x8086:0x100E`) for automated QEMU integration testing.

\---

## 2\. Workspace Architecture

Organize the repository as a Cargo workspace so `crates/router` can be exhaustively unit-tested on the host (`x86\_64-unknown-linux-gnu`) with `cargo test`, while `crates/boot` compiles to `BOOTX64.EFI` for `x86\_64-unknown-uefi`.

```text
/
├── Cargo.toml                  # Workspace definition
├── .cargo/config.toml          # Target flags \& runner scripts
├── crates/
│   ├── boot/                   # #!\[no\_std] #!\[no\_main] UEFI entry -> ExitBootServices -> main loop
│   ├── hal/                    # Physical DMA allocator, MMIO volatile wrappers, PCIe ECAM/IO, TSC clock, UART 16550
│   ├── drivers/                # NicDriver trait + Intel I226-V, Realtek RTL8168/8125, QEMU e1000
│   ├── router/                 # #!\[forbid(unsafe\_code)] L2/L3/L4 engine, NAT44, NDP, IPv6 FW, DHCPv4/v6-PD, UDP mgmt
│   └── mgmt-cli/               # Host-side std CLI tool to send encrypted UDP commands to the router
└── tests/
    └── qemu/                   # Scripts spinning up 2-NIC QEMU topologies (client VM <-> Rust router <-> uplink)
```

### Approved Dependencies (`no\_std` compatible)

none

\---

## 3\. Bootstrapping \& Bare-Metal HAL (`crates/boot`, `crates/hal`)

### Boot Sequence

1. Immediately disable the UEFI 5-minute watchdog timer (`set\_watchdog\_timer(0)`).
2. Initialize early logging to both UEFI stdout/framebuffer and `COM1` (`0x3F8`, 115200 8N1).
3. Locate ACPI RSDP from the UEFI configuration table; parse `MCFG` (for PCIe ECAM MMIO base) and `FADT`/`HPET` (for calibrating `RDTSC` to nanoseconds).
4. Allocate contiguous physical DMA memory regions *before* exiting Boot Services (using `AllocatePages` below 4 GiB if needed for legacy 32-bit safety, though both target NICs support 64-bit DMA).

   * Pre-allocate a fixed slab of 2,048-byte aligned packet buffers (e.g., 2,048 buffers per NIC = 4 MiB per port).
   * Ensure identity mapping (UEFI guarantees 1:1 virtual == physical addressing on x86\_64; preserve UEFI page tables or set up clean 1:1 page tables with `UC` / uncacheable attributes for NIC MMIO BAR regions).
5. Call `exit\_boot\_services()`. Never touch UEFI Boot Services again.
6. Set up a `#\[panic\_handler]` that dumps panic info and core registers over `COM1` serial and halts/reboots cleanly.

### Monotonic Clock

* Calibrate `RDTSC` frequency once at boot (via ACPI PM Timer or PIT channel 2).
* Expose `Instant::now\_ms() -> u64` for ARP/NDP aging, NAT44/IPv6 firewall timeouts, DHCP lease timers, and Router Advertisement intervals.

\---

## 4\. NIC Driver Specification (`crates/drivers`)

### Common Driver Trait

```rust
pub trait NicDriver {
    fn mac\_addr(\&self) -> \[u8; 6];
    fn link\_up(\&self) -> bool;
    fn mtu(\&self) -> u16;
    /// Non-blocking receive: fills `buf` or pops a zero-copy PacketBuf from the RX ring.
    fn try\_rx(\&mut self) -> Option<PacketBuf>;
    /// Non-blocking transmit: submits PacketBuf to TX ring; returns Err(buf) if ring is full.
    fn try\_tx(\&mut self, pkt: PacketBuf) -> Result<(), PacketBuf>;
    /// Reclaim completed TX descriptors back into the buffer slab.
    fn reclaim\_tx(\&mut self);
}
```

### PCIe Enumeration \& Initialization Rules

* Scan PCIe via ECAM (`MCFG`) with fallback to legacy `0xCF8`/`0xCFC`.
* For every matched NIC: enable **Memory Space (bit 1)** and **Bus Master (bit 2)** in PCI Command register (`0x04`), and disable Legacy Interrupts (**bit 10**).
* **Mandatory IPv6 Multicast Reception:** IPv6 Neighbor Discovery (NDP) relies on Ethernet multicast (`33:33:xx:xx:xx:xx`). Every driver MUST enable multicast reception (either all-multicast mode or programming the NIC's multicast hash filter) during initialization.

### Target 1: Intel I226-V (`igc` family)

* **PCI IDs:** Vendor `0x8086`, Device `0x125C` (I226-V). Also match `0x125B` (I226-LM), `0x125D` (I226-IT), and `0x15F3` (I225-V) as they share the register layout.
* **Canonical Reference:** Intel Ethernet Controller I225/I226 Datasheet (DocID 596659) and Linux `drivers/net/ethernet/intel/igc/`.
* **BAR:** BAR0 is 32-bit/64-bit MMIO register space.
* **Required Init Steps \& Hardware Errata Workarounds:**

  1. Perform MAC reset via `CTRL.RST` (offset `0x0000`, bit 26); wait for self-clear.
  2. Disable all interrupts (`IMC = 0xFFFF\_FFFF`).
  3. **CRITICAL Anti-Wedge Workarounds:**

     * Disable **PCIe ASPM** in the device's PCIe Capability Link Control register (preventing known I226-V link drop/wedge states under idle).
     * Disable **Energy Efficient Ethernet (EEE)** via the `EEER` / PHY MDIO registers (`MDIC` offset `0x0020`).
  4. Read permanent MAC address from `RAL0` (`0x5400`) and `RAH0` (`0x5404`).
  5. Configure Queue 0 only (single-queue polling):

     * RX Ring: `RDBAL(0)` (`0xC000`), `RDBAH(0)` (`0xC004`), `RDLEN(0)` (`0xC008`), `RDH(0)` (`0xC010`), `RDT(0)` (`0xC018`), `RXDCTL(0)` (`0xC028`, set `ENABLE` bit 25). Use Advanced Read/Write-back RX Descriptors (`SRRCTL(0)` `0xC00C`).
     * TX Ring: `TDBAL(0)` (`0xE000`), `TDBAH(0)` (`0xE004`), `TDLEN(0)` (`0xE008`), `TDH(0)` (`0xE010`), `TDT(0)` (`0xE018`), `TXDCTL(0)` (`0xE028`, set `ENABLE` bit 25). Use Advanced TX Data Descriptors with `RS` (Report Status) and `IFCS` + `EOP` flags.
  6. Enable RX (`RCTL` `0x0100`: `EN | BAM | MPE` — Broadcast Accept + Multicast Promiscuous Enable for IPv6 NDP) and TX (`TCTL` `0x0400`: `EN | PSP`).
  7. Issue memory fences (`core::sync::atomic::fence(Ordering::SeqCst)`) before updating `RDT`/`TDT` doorbells.

### Target 2: Realtek PCIe NICs (`RTL8111/8168` \& `RTL8125`)

* **PCI IDs:** Vendor `0x10EC`, Device `0x8168` (RTL8111/8168 1GbE) and `0x8125` (RTL8125 2.5GbE).
* **Canonical Reference:** Linux `drivers/net/ethernet/realtek/r8169\_main.c`.
* **BAR:** Usually BAR2 (64-bit MMIO) on PCIe cards; detect the first Memory BAR dynamically rather than hardcoding BAR0.
* **Required Init Steps \& Sub-Family Differences:**

  1. Software Reset: write `0x10` (`CmdReset`) to `ChipCmd` (`0x37`); poll until bit 4 clears.
  2. Unlock config registers (`Cfg9346` `0x50` = `0xC0`), disable interrupts (`IntrMask` = `0` — note: 16-bit at `0x3C` on RTL8168 vs 32-bit `0x38` on RTL8125).
  3. Read MAC address from `IDR0..IDR5` (`0x00..0x05`).
  4. Enable C+ mode (`CpCmd` `0xE0`) with 64-bit descriptor rings (256-byte aligned physical base addresses):

     * RX ring base: `RxDescAddrLow` (`0xE4`), `RxDescAddrHigh` (`0xE8`).
     * TX normal priority ring base: `TxDescStartAddrLow` (`0x20`), `TxDescStartAddrHigh` (`0x24`).
     * Set `EOR` (End of Ring, bit 30) on the final descriptor in each ring; set `OWN` (bit 31) on RX descriptors to hand them to hardware.
  5. Configure `RxMaxSize` (`0xDA`) to at least `1536` (or `2048`), `TxMaxSize` (`0xEC`), `TxConfig` (`0x40`), and `RxConfig` (`0x44`: accept physical match + broadcast + multicast).
  6. Program Multicast Hash Registers `MAR0` (`0x08`) and `MAR4` (`0x0C`) to `0xFFFF\_FFFF` so all IPv6 NDP multicast frames pass.
  7. Relock `Cfg9346` (`0x00`) and enable RX + TX (`ChipCmd` `0x37` = `0x0C`).
  8. **TX Doorbell Difference:** To trigger TX DMA after setting `OWN` on TX descriptors, write `0x40` (`NPQ`) to `TxPoll` at offset `0x38` on **RTL8168**, or write `0x01` to `TxPoll` at offset `0x90` on **RTL8125**.

### Target 3: QEMU Test NIC (`e1000`)

* **PCI ID:** `0x8086:0x100E`. Implement legacy RX/TX ring driver so `cargo xtask test-qemu` runs full end-to-end forwarding tests without physical hardware.

\---

## 5\. Dual-Stack Routing Engine (`crates/router`)

### Interface Model

Support at least 2 logical roles (assigned by config or PCI bus order):

* **WAN:** Untrusted uplink (DHCPv4 client + DHCPv6-PD client + SLAAC/RA listener).
* **LAN:** Trusted internal port(s) (static RFC1918 IPv4 e.g. `192.168.100.1/24` + delegated `/64` IPv6 prefix + link-local `fe80::...`, DHCPv4 server, IPv6 Router Advertisements).
* If more than 2 ports exist, treat extra ports as either separate routed LAN subnets or an optional L2 MAC-learning software bridge (default: separate routed subnets for simplicity).

### Packet Dispatch Pipeline (Per Polled Frame)

```text
RX Frame -> Validate Eth Header ->
  ├─ EtherType 0x0806 (ARP)      -> Update ARP table; if request for router IP, reply.
  ├─ EtherType 0x0800 (IPv4)     -> Validate IPv4 hdr \& checksum ->
  │    ├─ Dest == Router IPv4    -> Local IPv4 Handler (ICMPv4, DHCPv4, UDP Mgmt; DROP TCP!)
  │    └─ Otherwise              -> IPv4 NAT44 + Firewall + L3 Forwarder
  └─ EtherType 0x86DD (IPv6)     -> Validate IPv6 hdr ->
       ├─ Dest == Router IPv6 or Solicited-Node/All-Routers Multicast
       │                         -> Local IPv6 Handler (ICMPv6/NDP, DHCPv6, UDP Mgmt; DROP TCP!)
       └─ Otherwise              -> Stateful IPv6 Firewall + L3 Forwarder
```

### IPv4 Subsystem

1. **ARP Table:** Fixed-size table (e.g., 256 entries per interface) with 5-minute TTL, pending-packet hold slot (1–4 packets while ARP resolves), and periodic retry.
2. **Stateful NAT44 (NAPT / Masquerade):**

   * Fixed-size open-addressed hash table (e.g., 16,384 slots) keyed by `(proto, lan\_ip, lan\_port)` and reverse-indexed by `(proto, mapped\_wan\_port)`.
   * Protocols handled: **TCP** (track SYN/ESTABLISHED/FIN/RST timeouts: 60s handshake, 1h established, 30s closing), **UDP** (120s timeout), **ICMPv4 Echo** (keyed on Echo Identifier, 30s timeout).
   * Perform incremental RFC 1624 checksum updates on IPv4 header + TCP/UDP/ICMP headers upon translation.
   * Default-deny inbound WAN->LAN unless matching an active NAT entry or an explicit static port-forward rule.
3. **L3 Forwarding:** Decrement TTL (if <= 1, drop and send ICMPv4 Time Exceeded), recompute IPv4 checksum, longest-prefix-match lookup, rewrite L2 MACs, enqueue to egress NIC.
4. **Control Protocols:**

   * **WAN DHCPv4 Client:** Discover/Offer/Request/Ack state machine + T1/T2 lease renewal.
   * **LAN DHCPv4 Server:** Minimal static-pool allocator issuing IP, subnet mask, router IP, and configured DNS server IPs (e.g., `1.1.1.1`/`9.9.9.9` or upstream ISP DNS; no local DNS resolver required unless added later).

### IPv6 Subsystem (Native Routing — NO NAT66)

1. **Link-Local Addressing:** Auto-generate EUI-64 (or stable interface ID) `fe80::/64` address for every interface at boot; perform basic Duplicate Address Detection (DAD) via Neighbor Solicitation.
2. **Neighbor Discovery Protocol (NDP — RFC 4861):**

   * **Neighbor Cache:** Fixed-size table mapping `Ipv6Addr -> (MacAddr, State, ExpiresAt)` with `INCOMPLETE`, `REACHABLE`, `STALE`, `PROBE` states.
   * Respond to **Neighbor Solicitations (ICMPv6 Type 135)** targeting the router's link-local or global unicast addresses with **Neighbor Advertisements (Type 136)** (`R` router flag set).
   * Send **Router Solicitations (Type 133)** on WAN to discover default gateway MAC/link-local address from upstream **Router Advertisements (Type 134)**.
   * Periodically emit **Router Advertisements (Type 134)** on LAN (and immediately on receiving a LAN RS) advertising:

     * Router lifetime, MTU, and the delegated `/64` prefix (Autonomous `A` + On-Link `L` flags set for SLAAC).
     * Recursive DNS Server (RDNSS, RFC 8106) option so LAN clients get IPv6 DNS without needing a DHCPv6 server.
3. **WAN DHCPv6-PD Client (RFC 8415 — UDP 546/547):**

   * Request `IA\_PD` (Prefix Delegation) on WAN (and `IA\_NA` if required by ISP).
   * Slice the first `/64` from the delegated prefix (e.g., `/56` or `/60`) for the LAN interface, assign `<prefix>::1` to the router's LAN interface, and propagate into LAN RAs.
   * Support static IPv6 configuration fallback when DHCPv6-PD is unavailable (e.g., QEMU testing).
4. **IPv6 L3 Forwarding:**

   * Never fragment IPv6 packets. If packet length > egress MTU, drop and send **ICMPv6 Packet Too Big (Type 2)** with egress MTU.
   * Decrement Hop Limit (if <= 1, drop and send **ICMPv6 Time Exceeded (Type 3, Code 0)**).
   * Reject link-local (`fe80::/10`) and loopback (`::1`) packets from being forwarded across interfaces.
   * Longest-prefix-match lookup (`::/0` -> WAN default gateway, `<lan\_prefix>/64` -> LAN direct).
5. **Stateful IPv6 Firewall:**

   * Fixed-size connection table (e.g., 16,384 slots) keyed by normalized 5-tuple `(proto, lan\_ip, lan\_port, remote\_ip, remote\_port)`.
   * Allow all LAN -> WAN flows and create state; allow WAN -> LAN only if matching an existing state entry or an explicit allow rule.
   * Always permit essential transit ICMPv6 error messages (Packet Too Big, Time Exceeded, Dest Unreachable, Parameter Problem) matching active flows, and optionally rate-limited Echo Request/Reply per RFC 4890.

### Local Packet Policy (Packets Addressed to Router)

* **TCP (IPv4 \& IPv6):** **SILENTLY DROP.** Increment `stats.local\_tcp\_dropped`.
* **ICMPv4 / ICMPv6:** Answer Echo Request (ping) with Echo Reply; process NDP (RS/RA/NS/NA) on IPv6.
* **UDP:** Dispatch only to bound control ports:

  * DHCPv4 (67/68), DHCPv6 (546/547).
  * Remote Management port (e.g., UDP `51800`, **LAN interface only**).
  * All other local UDP ports: silently drop.

\---

## 6\. Remote Management Protocol (`crates/router/src/mgmt.rs` \& `crates/mgmt-cli`)

### Authenticated UDP Control Plane (LAN Only)

* **Packet Format:**
`\[version: u8]\[nonce: u64 LE]\[ciphertext + 16-byte Poly1305 tag]`
* **Security:** `ChaCha20Poly1305` using a 32-byte compile-time (or config-partition) Pre-Shared Key (PSK). Reject any packet with `nonce <= last\_accepted\_nonce` (anti-replay).
* **Commands (compact binary or line-text inside plaintext):**

  * `PING` -> uptime, link states, IPv4/IPv6 addresses, delegated prefix.
  * `STATS` -> per-NIC RX/TX packets, drops, NAT44 active entries, IPv6 FW active entries, `local\_tcp\_dropped`.
  * `SHOW\_TABLES` -> dump ARP, NDP, routing table, or active NAT/FW counts.
  * `ADD\_PORT\_FWD` / `DEL\_PORT\_FWD` -> add/remove IPv4 NAT port forwards or IPv6 inbound allow rules.
  * `REBOOT` -> trigger ACPI/keyboard-controller reset (or UEFI warm reset if available).

### Serial Console Fallback (`COM1` / `0x3F8`)

* Non-blocking poll on every N iterations of the main loop (e.g., every 1,024 loops so UART I/O never slows packet forwarding).
* Supports read-only diagnostics (`stats`, `if`, `arp`, `ndp`, `routes`, `reboot`).

\---

## 7\. Phased Implementation \& Verification Plan

The agent MUST execute and verify each milestone sequentially before advancing:

### Milestone 1: Host-Tested Dual-Stack Packet Engine (`crates/router`)

* Implement `RouterEngine::poll\_step()` operating on abstract in-memory mock NICs (`MockNic`).
* **Automated `cargo test` suite MUST verify:**

  * Local TCP SYN to router IPv4 and IPv6 is silently dropped and increments `local\_tcp\_dropped`.
  * IPv4 ARP resolution + NAT44 TCP/UDP/ICMP masquerading + return traffic translation + checksum correctness.
  * IPv6 NDP (NS/NA, RS/RA) + stateful IPv6 forwarding + Hop Limit expiration (ICMPv6 Time Exceeded) + MTU exceeded (ICMPv6 Packet Too Big) + unsolicited WAN->LAN TCP/UDP drop.
  * Authenticated UDP management command encryption, decryption, and replay rejection.

### Milestone 2: UEFI Boot + `ExitBootServices()` + QEMU `e1000` End-to-End

* Implement `crates/boot`, `crates/hal`, and `crates/drivers/src/e1000.rs`.
* Boot `BOOTX64.EFI` in QEMU with OVMF and **two `e1000` NICs** (LAN tap/socket + WAN slirp/tap).
* **Verification:** A simulated LAN client successfully pings and completes an HTTP/TCP request through the Rust router over both IPv4 (NAT44) and IPv6 (routed), while TCP directly to the router IP is ignored, and `mgmt-cli` retrieves live stats over encrypted UDP.

### Milestone 3: Realtek `RTL8168` \& `RTL8125` Driver

* Implement `crates/drivers/src/realtek.rs` covering `0x10EC:0x8168` and `0x10EC:0x8125` with C+ 64-bit rings, `MAR0..7` multicast acceptance, and split `TxPoll` doorbell handling.
* Verify register offsets against Linux `r8169\_main.c` and unit-test descriptor bit manipulation (`OWN`, `EOR`, `FS`, `LS`, length masks).

### Milestone 4: Intel `I226-V` Driver

* Implement `crates/drivers/src/igc.rs` covering `0x8086:0x125C` (and `0x125B`/`0x125D`/`0x15F3`) with single-queue Advanced RX/TX descriptors, `RCTL.MPE`, PCIe ASPM disable, and EEE disable.
* Verify register offsets against Intel I225/I226 Datasheet and Linux `igc` driver.

### Milestone 5: Hardware Bring-Up Checklist \& Release Image

* Provide a build script producing a bootable FAT32 disk image (`\\EFI\\BOOT\\BOOTX64.EFI`) plus a `config` build step for injecting the 32-byte UDP PSK and static LAN/WAN fallback settings.
* Include a serial boot diagnostic mode (`--features bringup-diag`) that dumps detected PCI devices, BAR addresses, link status, and raw RX frame headers to `COM1` for rapid physical hardware debugging.
