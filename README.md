# BlackBerry Q10: a CRC-only NVRAM factory flag, and the open question of booting a modified OS

**TL;DR** — On a BlackBerry Q10 (BB10, Qualcomm MSM8960) the secondary
bootloader (SBL2) reads a *factory-mode* flag from NVRAM and protects that flag
with **CRC32 only — there is no cryptographic signature on the NVRAM record**.
A process that can write the raw NVRAM partition (i.e. root) can therefore flip
the flag and make it persist. Setting it genuinely changes SBL2 behaviour: it
**skips one (secondary) OS-image ECC check**. That much is confirmed.

Does that let you boot a modified or unsigned OS? **So far, in my tests, no —
but I treat this as an open question, not a settled one.** I flashed two
deliberately-modified OS images with the flag set; both failed to boot
(red-LED). The most likely reason is a **primary image signature** — a
certificate chain carrying an RSA/ECC signature over a hash of the OS body —
that SBL2 appears to check in every boot mode and that the factory flag does
*not* seem to bypass. Regenerating that signature would need the vendor's
private key.

I state this cautiously on purpose: my earlier static + emulation analysis
once *confidently predicted the opposite* and was wrong (details below). So I
am not claiming the signature is unbreakable — only that this particular route
has not worked yet, and that **several avenues remain open** (see "What's still
open"). The firm, reproducible part is the NVRAM weakness itself; the
unsigned-boot goal is still live research.

This was carried out on **my own device**, as legitimate reverse-engineering /
security research. It deliberately contains **no NVRAM dumps, no keys, and no
device identifiers** (see "What is intentionally NOT included").

> A Korean version of this document is in [`README.ko.md`](README.ko.md).

## Background: the BB10 boot chain

`PBL → SBL1 → SBL2 → OS` (with TrustZone alongside). SBL2 is the
RIM/BlackBerry-customized final loader. Before handing control to the OS it
loads the OS image from the `os0`/`os1` eMMC regions and verifies it against
public keys embedded in / chained to the device's root of trust.

BB10 also has a *factory* boot mode intended for manufacturing, selected by an
NVRAM flag. The question this repo is working through is: **what exactly does
that flag change, and can it (or something near it) lead to booting a
self-built OS?**

## Part 1 — The firm finding: a CRC-only NVRAM factory flag

This part is confirmed and reproducible.

- The factory-mode decision is **not a hardware fuse**. It is a single NVRAM
  record (logical record 0 in SBL2's view; on-disk key `0x20160100` on the
  analysed device).
- SBL2 treats the record as *set* when its 4-byte value is in the range
  `0 < v ≤ 0x32 (50)` (a factory-mode remaining-boot-count semantic).
  Absent / `0` / `0xFFFFFFFF` = not set.
- **SBL2 validates NVRAM records with CRC32 only. It performs no signature
  check on them.** The secure-records hash / signature logic
  (`getSecureRecordsHash`, `IsNvRecordSigned`, `NV_OSSTORE_SecureRecordsHash`,
  …) exists only in the QNX `nvram_resource_manager` user-space service, which
  runs long *after* SBL2. Because the factory flag is a mutable counter the
  firmware itself toggles, it is necessarily *not* part of the signed
  secure-record set.
- Consequently anything that can write the raw NVRAM partition with a correct
  CRC32 can set this flag, and it persists across reboots.

### On-disk record format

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
`0xFFFFFFFF`), verified by reproducing existing stored CRCs bit-for-bit (e.g.
`CRC32(00 00 00 00) = 0x2144DF1C`). Setting the flag is a 9-byte change within a
single 4 KiB block: write value `0x00000032`, recompute `w3 = CRC32(value)`,
recompute `w7 = CRC32(header)`.

This was applied to the device (full backup retained) and **confirmed to
persist** across a cold power-cycle. So SBL2's factory-mode flag can be set
from root, permanently, with no signature required. That weakness is solid.

## Part 2 — What the flag changes (and what still seems to stand)

### It skips the *secondary* OS ECC check — confirmed

Tracing SBL2's OS verify/load path, when the factory flag is set SBL2 takes a
different branch in the loader (`cmp r6, #0 ; bne …`, where `r6` carries the
factory-mode value). On that branch the call to the OS **ECC verification**
routine (log string `"Verifying OS ECC"`) is **branched around** — it is not
executed. So this specific ECC check *is* skipped in factory mode.

### A *primary* image signature appears to run regardless — still standing

Before that branch is reached, SBL2 runs a **certificate-chain validation** of
the image (a separate routine from the "Verifying OS ECC" one). From the live
results below, this appears to run in **both** factory and product boot modes
and to check an RSA/ECC signature over a **hash of the OS image body** — the
signature living in the image's seal (a `QNXH-OS-1` trailer with `QNXH` /
`QNXL` / `QNX-` signature blocks). The factory flag does **not** appear to
bypass this one. "Appears / seems" is deliberate: this is inferred from boot
behaviour plus partial static analysis, and the static analysis has been wrong
before.

## Part 3 — The live test so far

Two deliberately-modified, re-packaged OS images were flashed to the device
(the vendor flasher's `--sign` only recomputes the container's final CRC word;
it does **not** regenerate the cryptographic signature blocks):

| Image | Body change | Container CRC | Result when booted |
|-------|-------------|---------------|--------------------|
| A | 1 byte flipped in the IFS body | recomputed, valid | **red-LED failure** |
| B | OS descriptor *type* field changed (`4 → 6`) | recomputed, valid | **red-LED failure** |

Both flashes themselves completed cleanly (signature-send + write all reported
OK), with the factory flag set. On boot, **both red-LED-failed** — like any
image whose body no longer matches its original signature. A known-good,
*unmodified* signed image on the same device, with the same factory flag, boots
normally.

Image B was built specifically to pass the one extra gate (an OS-type check)
that factory mode applies, with a correct container CRC — and it still failed.
The simplest explanation is the primary body signature described above. That is
the current best read of the evidence; it is **not** a proof that no modified
image can ever boot — only that these two did not.

## Part 4 — Why "just re-sign it" is not the easy way in

The OS body is protected by asymmetric (public-key) signing:

- **Signing happens once, at the vendor, with a private key** that never leaves
  the vendor and is never on the device or the wire. The vendor hashes the OS
  body and signs the hash; the signature ships inside the image.
- **The device only ever verifies, with public keys**, rooted in a hardware
  fuse (the OEM root public-key hash in QFPROM). Chain of trust: fused root hash
  ← root certificate ← intermediate ← OS-body signature.
- Changing one byte of the body changes its hash, so a signature made for the
  original body no longer matches. Producing a fresh valid signature needs the
  private key, and deriving the private key from the public key is the hardness
  assumption of RSA/ECC — i.e. infeasible by brute force.

So forging a signature is not the realistic door. The realistic doors are
elsewhere.

## Part 5 — What's still open

This is why I frame the result as an open question rather than a dead end:

- **SBL2's verification code itself.** A signed-boot chain is only as strong as
  its verifier. Length/offset checks, hash-range handling, certificate parsing,
  and the exact conditions under which each check runs are all worth auditing
  for a logic bug that lets a modified body through. This is the main
  legitimate research avenue, and it is not exhausted.
- **The factory-mode semantics I may still be misreading.** I was wrong once
  already about what the flag does. Other values, other NVRAM records, or other
  manufacturing/test modes may behave differently from what I have mapped.
- **The QNX→Linux handoff path**, which sidesteps the whole problem: boot the
  *genuine, signed* QNX image and transfer control to a Linux second stage from
  inside it (kexec-style), so SBL2 never has to accept a modified image at all.
  For the native-Linux goal this is the most promising route.

## Part 6 — How this went (methodology & the lesson)

The useful part of this project is the *shape* of the investigation, mistake
included:

1. **Goal, from the device owner:** understand this phone's boot security well
   enough to know whether a self-built OS could ever boot natively — on owned
   hardware, evidence-first.
2. **Discovery:** found the factory-mode decision is an NVRAM flag, not a fuse,
   and that SBL2 trusts NVRAM records by CRC32 alone. Decoded the record format,
   reproduced the CRCs, set the flag from root, confirmed it persists.
3. **Hypothesis:** "factory flag ⇒ SBL2 accepts a modified OS." A static trace
   of the ECC-skip branch seemed to support it.
4. **Over-confidence from emulation:** a Unicorn model of the type/boot-mode
   gate and the certificate validator *appeared* to confirm a modified (type-6)
   image would be accepted. It was a false positive — the crypto step was
   stubbed out, so the emulation never actually ran it.
5. **Ground-truth test:** built type-4 and then type-6 modified images, verified
   each against the known-good image byte-for-byte (only the intended bytes
   differed), re-verified the flash packaging, and flashed them. **Both
   red-LED-failed.** Recovered the device to its known-good image afterward.
6. **Reframe:** the flag skips a secondary check; a primary signature still
   appears to stand; the emulation had never exercised it. So the honest status
   is *route not found yet*, with the avenues in Part 5 still open.

**The lesson cuts both ways:** a static branch trace or an emulation that
returns "accept" is a *hypothesis*, not proof — especially when the emulation
never runs the signature math. But the inverse is also true: two failed flashes
are evidence, not a proof of impossibility. The device is the ground truth for
*what happened*; the *why*, and whether another route exists, stays open.

## Scope & honest limitations

- **Requires pre-existing root** (raw write to the NVRAM partition). The NVRAM
  weakness is therefore a defense-in-depth / integrity finding, not a remote or
  privilege-escalation exploit.
- **Confirmed on:** one BlackBerry Q10 (SQN100-3), Qualcomm MSM8960, one SBL2
  build. Exact record keys, value semantics and SBL2 offsets vary per build.
- The NVRAM-CRC weakness *mechanism* (SBL2 trusting NVRAM by CRC only, running
  before any OS-level NVRAM signature enforcement) is plausibly shared across
  MSM8960-based BB10 devices, but this is an **untested hypothesis**.
- The unsigned/modified-OS-boot goal is **not achieved via this flag in the
  tests so far**, and is **not proven impossible** — it is ongoing research.

## Ethics / responsible use

Done on hardware I own, to understand and document its boot security. Do this
only on devices you own. Modifying boot-critical storage can permanently brick a
device (it took a full stock reflash to recover after each failed test). Nothing
here is a tool for attacking devices you do not control: it requires root you
already have.

## What is intentionally NOT included

To protect the device and its owner, this repository does **not** contain: the
NVRAM dump or any of its contents, any cryptographic keys, any device
identifiers (IMEI, serial numbers, PINs), calibration data, or access
credentials. Only the mechanism, the record format, the CRC construction, the
control-flow analysis, the live-test outcomes, the open avenues, and the
methodology are documented.
