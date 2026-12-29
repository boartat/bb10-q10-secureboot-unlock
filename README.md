# BlackBerry Q10 Secure-Boot Unlock via a CRC-only NVRAM Factory Flag

**TL;DR** — On a BlackBerry Q10 (BB10, Qualcomm MSM8960) the secondary
bootloader (SBL2) decides whether to enforce the OS image's ECC signature
based on a single NVRAM *factory-mode* record. SBL2 trusts that record using
**only a CRC32 integrity check — there is no cryptographic signature on it**.
All signature / secure-record enforcement for NVRAM lives in the QNX
user-space NVRAM manager, which only runs *after* SBL2. Therefore a process
that can write the raw NVRAM partition (i.e. root) can set the factory flag
with a valid CRC32, and SBL2 — running first — will honor it and boot an
**unsigned OS image**. The unlock state is protected by a CRC, not by a
signature or a hardware fuse.

This repository documents the analysis and the mechanism. It was carried out
on **my own device**, as legitimate reverse-engineering / security research.
It deliberately contains **no NVRAM dumps, no keys, and no device
identifiers** (see "What is intentionally not included").

> A Korean version of this document is in [`README.ko.md`](README.ko.md).

## Background: the BB10 boot chain

`PBL → SBL1 → SBL2 → OS` (with TrustZone alongside). SBL2 is the
RIM/BlackBerry-customized final loader. Before handing control to the OS it
loads the OS image from the `os0`/`os1` eMMC regions and verifies the image's
ECC signature against a public key embedded in SBL2.

BB10 also has a *factory* boot mode intended for manufacturing. When active,
SBL2 is permitted to load an OS image **without** passing signature
verification.

## The weakness

- The factory / accept-unsigned decision is **not a hardware fuse**. It is a
  single NVRAM record (logical record 0 in SBL2's view; on-disk key
  `0x20160100` on the analyzed device).
- SBL2 treats the record as *unlocked* when its 4-byte value is in the range
  `0 < v ≤ 0x32 (50)` (a factory-mode remaining-boot-count semantic).
  Default / absent / `0` / `0xFFFFFFFF` = locked.
- **SBL2 validates NVRAM records with CRC32 only. It performs no signature
  check on them.** The secure-records hash / signature logic
  (`getSecureRecordsHash`, `IsNvRecordSigned`, `NV_OSSTORE_SecureRecordsHash`,
  …) exists only in the QNX `nvram_resource_manager` user-space service, which
  runs long after SBL2.
- Because the factory flag is a mutable counter the firmware itself toggles,
  it is necessarily *not* part of the signed secure-record set — so nothing
  cryptographic protects it.
- Consequently: anything that can write the raw NVRAM partition with a correct
  CRC32 can flip SBL2's secure-boot policy.

## Analysis

### 1. The accept-unsigned gate

A small SBL2 routine reads NVRAM logical record 0 and returns "accept
unsigned" iff the record is present, length 4, value `≠ 0xFFFFFFFF`, and
`0 < value ≤ 0x32`. The *same* logical record is written by SBL2's own
factory-mode setter (which stores `0x32`), confirming that read and write
target one record.

### 2. The controlling NVRAM record & on-disk format

NVRAM is stored as a 4 KiB-block log of `"NVRE"` records. Each small record is:

```
[optional "NVRE" tag (4B)]
+0x00 key
+0x04 seq
+0x08 w3   = CRC32(value)
+0x0c flags
+0x10 slot/size (0x30 for small records)
+0x14 len
+0x18 w7   = CRC32(header bytes +0x00 .. +0x18)
+0x1c value (len bytes, stored inline)
```

Both `w3` and `w7` are standard zlib CRC32 (poly `0xEDB88320`, init/xorout
`0xFFFFFFFF`). This was verified by reproducing the stored CRCs of existing
records bit-for-bit. For example `CRC32(00 00 00 00) = 0x2144DF1C`, which
matches the stored `w3` of the locked factory record.

**Setting the flag** means: change the 4-byte value to `0x00000032`, recompute
`w3 = CRC32(value)`, then recompute `w7 = CRC32(header)`. That is the entire
"unlock write" — 9 bytes within a single 4 KiB block.

### 3. Static proof: the flag disables OS signature verification

Tracing SBL2's OS verify/load path:

1. The accept-unsigned gate returns non-zero when the factory flag is set.
2. In the OS verify/load function, when the gate is non-zero SBL2 **skips the
   region-verify-and-fallback loop** and calls the loader with a *skip-verify*
   argument equal to the gate result.
3. Inside the loader that argument is checked (`cmp r6, #0 ; bne …`). When it
   is non-zero, the call to the OS **ECC signature verification** routine (log
   string `"Verifying OS ECC"`, which drives the ECC primitive against the
   embedded public key) is **branched around** — i.e. never executed.

So with the factory flag set, SBL2 loads and boots the OS image **without**
verifying its ECC signature. (Concrete function/offset references exist for the
specific SBL2 build analyzed; they will differ across builds.)

**Corollary:** on the accept-unsigned path SBL2 also skips the normal
verify-failure fallback, so the loaded image must still be a valid, *bootable*
image. The flag removes the *signature* requirement, not the requirement that
the image actually runs.

## What was done (on an owned device)

- Read-only reverse engineering of the device's SBL2 (from a boot-partition
  image) and of the QNX NVRAM-manager binaries.
- Full decode and independent CRC verification of the NVRE record format
  against the live store.
- Constructed and offline-validated a 9-byte modification flipping the factory
  flag `0 → 0x32` with both CRCs recomputed.
- Applied the change to the device's NVRAM region (one 4 KiB block), with a
  full backup retained.
- Confirmed, via a cold power-cycle, that the value **persists** across reboot
  and that the device still boots normally — i.e. its SBL2 is now in the
  "accept unsigned OS" state.
- Established, at the code level, that this flag bypasses SBL2's OS ECC
  verification (section 3).

**Not yet demonstrated live:** actually booting a deliberately-unsigned OS
image through SBL2. That requires modifying an `os*` region and carries a real
bricking risk on a single device; the code path is proven statically.

## Scope & honest limitations

- **Requires pre-existing root** (raw write access to the NVRAM partition).
  This is therefore a secure-boot / defense-in-depth weakness — a way to defeat
  image signing and gain an unlock/persistence from root — **not** a remote or
  privilege-escalation exploit by itself.
- **Confirmed on:** one BlackBerry Q10 (SQN100-3), Qualcomm MSM8960.
- **Does it apply to all BB10 devices? Unclear, but plausible — stated
  honestly:**
  - The *mechanism* (a factory / accept-unsigned boot mode gated by NVRAM,
    with SBL2 running before any OS-level NVRAM signature enforcement) is a
    BB10 design trait and is not specific to one model.
  - The specific *weakness* shown here — SBL2 trusting the factory record with
    CRC32 only, no signature — is **confirmed only on this Q10's MSM8960
    SBL2**.
  - It is **plausible that other MSM8960-based BB10 devices, and possibly the
    wider BB10 line, share it**, because they share the same SBL2 lineage and
    NVRAM design. But this has **not been verified on any other model**, and
    exact record keys, value semantics and SBL2 offsets will vary per build.
  - Treat BB10-wide applicability as an **untested hypothesis, not a claim.**

## Ethics / responsible use

This was done on hardware I own, to understand and document its boot security.
Do this only on devices you own. Modifying boot-critical storage can
permanently brick a device. Nothing here is a tool for attacking devices you do
not control — it requires root you already have.

## What is intentionally NOT included

To protect the device and its owner, this repository does **not** contain: the
NVRAM dump or any of its contents, any cryptographic keys, any device
identifiers (IMEI, serial numbers, PINs), calibration data, or access
credentials. Only the mechanism, the record format, the CRC construction, and
the control-flow analysis are documented.
