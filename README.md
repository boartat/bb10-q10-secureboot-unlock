# BlackBerry Q10: a CRC-only NVRAM factory flag, and why it does **not** defeat OS-image signing

**TL;DR** — On a BlackBerry Q10 (BB10, Qualcomm MSM8960) the secondary
bootloader (SBL2) reads a *factory-mode* flag from NVRAM and protects that flag
with **CRC32 only — there is no cryptographic signature on the NVRAM record**.
A process that can write the raw NVRAM partition (i.e. root) can therefore flip
the flag and make it persist. Setting it genuinely changes SBL2 behaviour: it
**skips one (secondary) OS-image ECC check**.

I originally concluded this was enough to boot an unsigned OS. **A live flash
test proved that conclusion wrong.** SBL2 still rejected deliberately-modified
OS images (red-LED boot failure) — both a minimal 1-byte body change and a
change to the OS descriptor *type* field. The reason: SBL2 enforces a
**primary image signature** — a certificate chain carrying an RSA/ECC signature
over a hash of the OS body — in **every** boot mode, and the factory flag does
**not** bypass that. Without the vendor's private signing key the signature
cannot be regenerated, so any modification is rejected.

So the honest result is a **negative** one: the CRC-only NVRAM factory flag is a
real NVRAM-integrity weakness and disables a *secondary* check, but **by itself
it does not let you boot a modified or unsigned OS.** Image signing holds.

This repository documents the analysis, the live test, and the correction. It
was carried out on **my own device**, as legitimate reverse-engineering /
security research. It deliberately contains **no NVRAM dumps, no keys, and no
device identifiers** (see "What is intentionally NOT included").

> A Korean version of this document is in [`README.ko.md`](README.ko.md).

## Background: the BB10 boot chain

`PBL → SBL1 → SBL2 → OS` (with TrustZone alongside). SBL2 is the
RIM/BlackBerry-customized final loader. Before handing control to the OS it
loads the OS image from the `os0`/`os1` eMMC regions and verifies it against
public keys embedded in / chained to the device's root of trust.

BB10 also has a *factory* boot mode intended for manufacturing, selected by an
NVRAM flag. The question this repo set out to answer was: **what exactly does
that flag change, and is it enough to boot an unsigned OS?**

## Part 1 — The real finding: a CRC-only NVRAM factory flag

This part is correct and reproducible.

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
  CRC32 can set this flag and it will persist across reboots.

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
persist** across a cold power-cycle. So SBL2's factory-mode flag can indeed be
set from root, permanently, with no signature required. That weakness is real.

## Part 2 — What the flag actually does (and what it does not)

### What it does: skips the *secondary* OS ECC check

Tracing SBL2's OS verify/load path, when the factory flag is set SBL2 takes a
different branch in the loader (`cmp r6, #0 ; bne …`, where `r6` carries the
factory-mode value). On that branch the call to the OS **ECC verification**
routine (log string `"Verifying OS ECC"`) is **branched around** — it is not
executed. That part of the earlier static analysis is correct: this specific
ECC check is skipped in factory mode.

### What it does NOT do: it does not skip the *primary* image signature

Before that branch is ever reached, SBL2 runs a **certificate-chain
validation** of the image (a separate routine from the "Verifying OS ECC" one
above). This runs in **both** factory and product boot modes, and it checks an
RSA/ECC signature over a **hash of the OS image body**. The signature lives in
the image's seal (a `QNXH-OS-1` trailer containing `QNXH` / `QNXL` / `QNX-`
signature blocks). The factory flag does not bypass this check.

I missed this in the first pass because:

1. I described the ECC-skip branch and concluded "signature verification is
   disabled," without accounting for the *earlier*, always-run certificate
   check.
2. A Unicorn emulation of the certificate-validation routine appeared to
   confirm the image was "accepted" identically for a stock and a modified
   image — but that was a **false positive**: the stubs around the routine made
   it return *before* the body-hash / signature step ran. The emulation never
   exercised the cryptography. An emulation that returns "pass" without running
   the crypto proves nothing.

## Part 3 — The live test that settled it

Two deliberately-modified, re-packaged OS images were flashed to the device
(the vendor flasher's `--sign` only recomputes the container's final CRC word;
it does **not** and cannot regenerate the cryptographic signature blocks):

| Image | Body change | Container CRC | Result when booted |
|-------|-------------|---------------|--------------------|
| A | 1 byte flipped in the IFS body | recomputed, valid | **red-LED failure** |
| B | OS descriptor *type* field changed (`4 → 6`) | recomputed, valid | **red-LED failure** |

Both flashes themselves completed cleanly (signature-send + write all
reported OK), with the factory flag set. On boot, **both red-LED-failed** —
exactly like any unsigned image. A known-good, *unmodified* signed image on the
same device, with the same factory flag, boots normally. The only difference
between "boots" and "fails" is whether the OS body still matches its original
signature.

Image B is the decisive one. It was built specifically to pass the one extra
gate (an OS-type check) that factory mode applies, and its container CRC was
correct — yet it still failed, because changing the type field changed the OS
body, which broke the primary signature that factory mode does not skip.

**Conclusion:** the CRC-only NVRAM factory flag disables a secondary ECC check
but **not** the primary image signature, so setting it does **not** enable
booting a modified or unsigned OS on this device.

## Part 4 — Why the signature can't just be regenerated

The OS body is protected by asymmetric (public-key) signing:

- **Signing happens once, at the vendor, with a private key** that never leaves
  the vendor and is never on the device or the wire. The vendor hashes the OS
  body and signs the hash; the signature ships inside the image.
- **The device only ever verifies, with public keys**, rooted in a hardware
  fuse (the OEM root public-key hash in QFPROM). Chain of trust: fused root hash
  ← root certificate ← intermediate ← OS-body signature.
- Changing one byte of the body changes its hash, so the signature no longer
  verifies. Producing a new valid signature needs the private key, and deriving
  the private key from the public key is the hardness assumption of RSA/ECC —
  i.e. infeasible.

That leaves only three theoretical ways past it, and none is available here:
(1) obtain the vendor's private key — not possible; (2) replace the fused root
public key — a one-way fuse write, out of scope and brick-prone; (3) find a bug
in SBL2's own signature-verification code — the only legitimate remaining
research avenue, and a hard one.

## Part 5 — How this went (methodology & the lesson)

The useful part of this project is the *shape* of the investigation, including
the mistake:

1. **Goal, from the device owner:** understand this phone's boot security well
   enough to know whether a self-built OS could ever boot natively — on owned
   hardware, evidence-first.
2. **Discovery:** found the factory-mode decision is an NVRAM flag, not a fuse,
   and that SBL2 trusts NVRAM records by CRC32 alone. Decoded the record format
   and reproduced the CRCs. Set the flag from root; confirmed it persists.
3. **Hypothesis:** "factory flag ⇒ SBL2 accepts an unsigned OS." Static tracing
   of the ECC-skip branch seemed to support it.
4. **Over-confidence from emulation:** a Unicorn model of the type/boot-mode
   gate and of the certificate validator *appeared* to confirm a modified
   (type-6) image would be accepted. It was a false positive — the crypto step
   was stubbed out.
5. **Ground-truth test:** built type-4 and then type-6 modified images, verified
   each against the known-good image byte-for-byte (only the intended bytes
   differed), re-verified the flash packaging, and flashed them. **Both
   red-LED-failed.**
6. **Correction:** the flag skips a secondary check only; the primary image
   signature is enforced in all modes; the emulation had never exercised it.
   Recovered the device to its known-good image.

**The lesson:** on a signed-boot target, a static branch trace and an emulation
that returns "accept" are *hypotheses*, not proof — especially when the
emulation never runs the actual signature math. The device is the ground truth,
and here it says: this flag does not defeat image signing.

## Scope & honest limitations

- **Requires pre-existing root** (raw write to the NVRAM partition). The NVRAM
  weakness is therefore a defense-in-depth / integrity finding, not a remote or
  privilege-escalation exploit.
- **Confirmed on:** one BlackBerry Q10 (SQN100-3), Qualcomm MSM8960, one SBL2
  build. Exact record keys, value semantics and SBL2 offsets vary per build.
- The NVRAM-CRC weakness *mechanism* (SBL2 trusting NVRAM by CRC only, running
  before any OS-level NVRAM signature enforcement) is plausibly shared across
  MSM8960-based BB10 devices, but this is an **untested hypothesis, not a
  claim**.
- The headline negative result — factory flag alone does **not** boot an
  unsigned OS — is **demonstrated live on this device**.

## Ethics / responsible use

Done on hardware I own, to understand and document its boot security. Do this
only on devices you own. Modifying boot-critical storage can permanently brick a
device (it took a full stock reflash to recover after each failed test). Nothing
here is a tool for attacking devices you do not control: it requires root you
already have, and its main conclusion is that the OS signature **holds**.

## What is intentionally NOT included

To protect the device and its owner, this repository does **not** contain: the
NVRAM dump or any of its contents, any cryptographic keys, any device
identifiers (IMEI, serial numbers, PINs), calibration data, or access
credentials. Only the mechanism, the record format, the CRC construction, the
control-flow analysis, the live-test outcome, and the methodology are
documented.
