# Attack-Surface Analysis — Every Angle Examined

This is the core security analysis: each attack avenue against the bootloader
lock, what was tried, and the verdict. Negative results are documented as
rigorously as positive ones — that is the point of the exercise.

---

## A. Plaintext partition writes (devinfo / persistent)

**Idea:** The lock-relevant state is read from plaintext partitions. Write
`devinfo.is_unlocked = 1` and `persistent[last] |= 1` to flip the lock.

**What was done:**
- The Firehose `program`/`ws` path is sector-allowlisted (rejects writes to
  `devinfo`'s region). Threshold observed around sector `0x2e0200`.
- The Firehose **`patch`** path has a *different, looser* guard. Using it on the
  correct LUN (devinfo is on **LUN3**, not LUN0), the write succeeded:
  ```xml
  <patch SECTOR_SIZE_IN_BYTES="4096" byte_offset="13"
         physical_partition_number="3" size_in_bytes="1"
         start_sector="3846" value="1" filename="DISK"/>
  ```
  Confirmed by name: `devinfo` magic `SAMANDR-BOOT!`, byte `0x0D = 0x01`.

**Verdict: WRITE SUCCEEDS, EFFECT IS NIL.** The byte persists across reboot but
is **ignored by the secure gate**. Live reads later showed both `devinfo` and
`persistent` already in the "unlocked/allowed" state, yet the device remained
locked and rejected custom boot (`SECURE CHECK FAIL : BOOT`). The authoritative
state is the signed `secdata` + RPMB, which override the plaintext values.

---

## B. Content authentication bypass (flash an unsigned image)

**Idea:** Defeat the signature check so a custom `boot`/`vbmeta`/`super` flashes.

**What was examined:** `Odin.pe!FUN_00018948` (SecAuth) → `FUN_00018f90`
(`Sec_Auth_Odin.c`).

- SHA-256 the image via the UEFI crypto protocol.
- RSA-decrypt the attached signature with a **trusted key** (`FUN_0004b77c`,
  key sourced from firmware data, not the image).
- Size-check the digest (`== 0x20`), then **full 32-byte `memcmp`**.

**Verdict: SOUND.** Textbook RSA-PKCS#1. No truncation, no length confusion, no
logic shortcut. The attacker controls only the image and its attached signature
and cannot forge a valid signature without the private key.

### B.1 Per-partition auth-policy table

`Odin.pe` selects a verification scheme per partition from a 36-entry table
(`DAT_00186968`, stride `0x58`), keyed by the host-supplied partition **name**.
`authType == 0` would mean "no signature check" — a bypass. **No table entry has
`authType 0`.** Observed mapping:

| authType | partitions |
|---|---|
| `0x0a` | xbl, xbl_config, aop, rpm, tz, hyp, sec, secdata, uefisecapp, pmic, abl, bksecapp, ddr, tziccc, hdm, vk, em, storsec, keymaster, cmnlib, cmnlib64, apdp, msadp, qupfw, pit, multiimgoem, devcfg |
| `0x0b` | boot |
| `0x0c` | recovery |
| `0x0d` | dtbo |
| `0x0e` | dtb |
| `0x0f` | vbmeta, vbmeta_samsung |
| `0x10` | modem, mdmddr |
| `0x12` | edtbo |

(`devinfo`/`persistent` are absent → not VaultKeeper-gated at this layer, which
is why the plaintext write in **A** succeeds — but they are not the authority.)

### B.2 Signed-region / AVB-footer confusion

`FUN_0001fac0` + `FUN_0001f1c8` (AVB footer parser) let the **image** influence
the signed-region boundary (classic AVB-confusion territory). **Verdict: not
exploitable** — moving the boundary only changes *what* is hashed; the signature
at that offset must still be a valid RSA signature over that region by the
trusted key. Repurposing a legitimately-signed image's signature fails the
moment any covered byte changes.

---

## C. Memory corruption in the download-mode parsers

**Idea:** A buffer overflow in a pre-auth parser gives EL1 code execution,
bypassing the content-auth walls entirely.

**What was found:**
- **C1 — PIT parser OOB stack write** (`FUN_00008040`): real, canary-bypassing,
  return-address-controlling — but **gated behind the PIT signature check**
  (proved live). See [`02-c1-pit-bug.md`](02-c1-pit-bug.md).
- **CheckBootPartition stack smash** (`FUN_00004dd0` → `FUN_0000d134`): an
  unbounded `AsciiStrToUnicodeStr` widens a partition **name** into a 72-byte
  stack buffer (`auStack_80`). EDK2 `ASSERT` bounds are compiled out in release.
  A name > 36 chars smashes the frame. **But** the name comes from the
  signature-checked PIT → same wall as C1.
- **Flash handler copies** (`FUN_00004138`): downstream of `SecAuthRet` →
  post-auth.

**Verdict: every reachable memory-corruption primitive is fed from PIT/flash
data that passes through the secure check first.** The unauthenticated commands
(handshake, session setup, device-info, reboot) use only fixed-size copies.

---

## D. Auth-logic bypass in TrustZone

**Idea:** A logic flaw in the TZ component that decides unlock, satisfiable by a
crafted-but-unsigned blob (would fit a "unlock in seconds" service).

**What was examined:**
- `vaultkeeper.mbn` — turned out to be Samsung's **Android app-credential
  vault** (clients like `com.android.phone`, `system_server`), not the
  bootloader-unlock authority. `check_write_protection` is a per-client policy
  table; no skip for the unlock bit. See [`04-vaultkeeper-model.md`](04-vaultkeeper-model.md).
- `uefi_sec.mbn` (uefisecapp) — the **UEFI authenticated-variable** service:
  `AuthenticateVariable` → PKCS#7 (`secpkcs7_verify_si`) →
  `qsee_rsa_verify_signature` with the OEM key. Thorough descriptor/size checks,
  real crypto, no unsigned path to flip security state.

**Verdict: SOUND.** The TZ side is RSA/PKCS#7 gated with fused/OEM keys.

---

## E. Qualcomm EDL / Sahara / Firehose

**Idea:** Exploit the lowest-level flash protocol (where historic Qualcomm EDL
bugs live).

**What was found:**
- The **Firehose loader** we possess (`prog_firehose_ddr.elf`) has `peek`/`poke`
  compiled out, `patch` bounds-guarded, `program` sector-allowlisted.
- The **Sahara** protocol command-loop (the deepest pre-auth parser) is in the
  **SM8250 PBL mask ROM** — not in any firmware file, not dumpable without
  pre-existing code execution (chicken-and-egg).
- **Live Firehose XML-parser fuzzing** (malformed/oversized/edge-value control
  commands, liveness-checked) produced **no crash** across the corpus. See
  [`05-live-edl-findings.md`](05-live-edl-findings.md).

**Verdict: no software-reachable seam found.** The one place a fresh bug could
hide (PBL Sahara) is in silicon we cannot read.

---

## F. Anti-rollback / downgrade

**Idea:** Downgrade to an older, unlockable bootloader.

**Verdict: blocked.** US Snapdragon S20 (U/U1/W) was unlockable only on
bootloader **v1** (pre ~Feb/Mar 2021), and **anti-rollback fuses** prevent
downgrading to it from a later build. (This device *is* on v1 / Nov-2020, so
downgrade is moot here — but the door the private services used was closed by
Samsung on later builds and cannot be reopened.)

---

## Summary verdict

| Avenue | Reachable? | Blocked by |
|---|---|---|
| A. Plaintext partition write | writes OK, **no effect** | signed secdata / RPMB override |
| B. Content-auth bypass | no | RSA-PKCS#1, OEM key, no authType-0 |
| C. Memory corruption | no (bugs exist, all gated) | PIT/flash SecAuth runs first |
| D. TZ auth-logic bypass | no | PKCS#7/RSA, fused/OEM keys |
| E. EDL / Sahara / Firehose | no | loader hardened; PBL in ROM |
| F. Anti-rollback downgrade | no | rollback fuses |

**Conclusion:** A pure-software bootloader unlock of this device, from inputs an
owner/attacker can write, is not possible. The remaining theoretical avenues are
a private download-mode exploit reachable only by hardware-level live tracing,
a bug in the TZ monitor (`tz.mbn`, not deep-dived), or a hardware attack
(glitching / JTAG).
