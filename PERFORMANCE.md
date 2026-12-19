# Forwarding performance tracker

**First target:** lossless, full-duplex 2.5 GbE on two physical ports with
one polling core, NAT44 and the IPv6 firewall enabled. At 64 bytes including
FCS, plus 8 bytes of preamble/SFD and 12 bytes of inter-frame gap, that is
3.72 Mpps per direction, 7.44 Mpps total. A 10 GbE target (14.88 Mpps per
direction) also needs a supported 10 GbE controller and driver.

## Baseline (2027b8d)

- One queue per port, 256 descriptors per ring, 2 KiB DMA buffers. A poll
  handles up to 16 frames per port, but each Intel RX/TX descriptor gets a
  fenced tail write. Realtek uses RX ownership and a TX kick per frame.
- The default release UEFI forwarding path clears 2,048 bytes and copies
  four 2,056-byte `PacketBuf` values even for a short packet, besides the
  actual RX and TX copies. These are CPU operations, not PCIe transfers.
- 16,384 slots per address family, 72 bytes per slot. NAT44 with its port
  map occupies 1.31 MiB; IPv6 state occupies 1.13 MiB. Dynamic replies
  search for the same peer twice. The neighbor cache scans up to 256 entries.
- UEFI watchdog disabled, Boot Services exited. Firmware mappings retained.
  No physical throughput or cycles-per-packet measurements yet.

## Work queue

- [x] Batch doorbells across a poll of up to 32 frames per input. Publish
  partial bursts, timer traffic and recycled RX descriptors even on drops;
  never wait for the next packet. Preserve DMA ordering and Realtek recovery.
- [x] Reuse RX storage and pass frames by reference through forwarding.
  Copy only the valid bytes to/from DMA, zero short-frame TX padding and
  retain an owned packet when waiting for ARP/NDP.
- [x] Reclaim TX with fewer than 32 free descriptors, retry on a full ring,
  and drain completions before the 100 ms link and stall check.
- [x] Reuse the verified inbound NAT slot after route, TTL and MTU checks.
  Keep per-boot keyed hashing, remote endpoint filtering, bounded work and
  fresh admission for TCP tuple reuse after closure.
- [x] Measure neighbor lookup cost and optimize repeated next-hop lookups.
  Each port keeps 512 bytes of slot hints; always check the full address
  against the current slot before using it.
- [x] Add low-overhead counters for burst sizes, doorbells, TX pressure and
  drops. Separate established-flow throughput from admission and expiry.
- [x] Pack IPv4 hash input into two words instead of five without removing
  any tuple fields or changing SipHash-2-4. The slot layout is unchanged.
- [ ] Evaluate RX checksum status with software fallback, compact IPv4
  state, cached checksum deltas, prefetch and SIMD only against measurements.
  Do not assume firmware enabled vector state or the NIC has DDIO.
- [ ] Qualify each physical NIC, including full rings, idle completion,
  Realtek re-kicks and recovery from actual controller stalls.

## Evidence so far

- The mock driver publishes 33 queued frames in two polls (32, then 1).
  QEMU `e1000` and `e1000e` forward alternating short and long UDP frames
  in order with zero padding. The suite also exercises isolated packets
  and ring wrap. In one `e1000e` trace, six forwarded frames shared one
  TDT write and one RDT write. Burst size depends on arrivals, not a timer.
- In the default optimized UEFI image the scratch frame is initialized
  before polling. The four fixed-size copies are gone from forwarding
  with a resolved neighbor. The RX and TX DMA copies remain; this is not
  zero-copy forwarding.

### Established NAT44 reply replay

```sh
cargo test --locked --release -p router --lib established_nat44_reply_cost -- --ignored --nocapture
```

Median ns/reply for one warm UDP flow, with the LAN neighbor first or
behind 240 other entries. Each build ran on the same pinned Ryzen 9 9950X
logical CPU, seven samples of 10,000 full 32-frame polls. The starting
build already includes the batched I/O and scratch-buffer changes.

| Build | First | Behind 240 |
| --- | ---: | ---: |
| Before lookup changes | 110.0 | 174.9 |
| Reuse verified NAT slot | 86.9 | 144.3 |
| Add neighbor hints and counters | 86.8 | 86.3 |
| Pack IPv4 hash input | 83.0 | 82.8 |

This compares host routing code with a 64-slot test table, fixed time and
60-byte frames without FCS. It excludes firmware, NIC DMA, TX copies and
MMIO. It is not a throughput estimate for a physical port.

## Counters

Use `perf` on COM1 or `SHOW_TABLES perf` over authenticated management.
Compare deltas between snapshots using `uptime_ms`. Unlike `STATS`, this
report does not scan the flow tables.

- `nat44_new` and `fw6_new` count admissions, not hits. `*_expired` counts
  timed-out slots when reclaimed, not live evictions or bulk table clears.
- `rx_bursts` counts nonempty input polls and `rx_full` counts those that
  reached 32 frames. Divide `rx` by `rx_bursts` for mean receive burst size.
- `rx_db` and `tx_db` count runtime doorbells, including Realtek TX re-kicks.
  Realtek returns RX ownership without a doorbell. `tx_low` counts TX
  notifications with fewer than 32 software descriptors free.
- `tx` counts enqueues, not wire delivery. `tx_drops` counts rejected
  enqueues and is included in `drops`. Control traffic also counts; a
  management snapshot can precede the current poll's doorbells.

## Qualification

Use the [host and QEMU checks](README.md#verification-and-hardware-bring-up)
for correctness, not as a wire-rate benchmark. Inspect optimized firmware
with `cargo rustc --locked --release -p boot --target x86_64-unknown-uefi -- --emit=asm,llvm-ir`.

On an isolated physical setup, record the revision, CPU and sustained clock,
NIC IDs, negotiated PCIe speed/width and topology. Verify coherent write-back
DMA memory and uncached register mappings. Disable `bringup-diag`. Measure
offered and received packets at the peers, loss and latency in each direction
and simultaneously, with 64-byte, mixed and MTU frames. Vary flow count and
churn. Check isolated packets, idle recovery, ring wrap and cable reconnects.
Record results here; TX enqueue counts alone do not establish delivery.
