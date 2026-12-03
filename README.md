# Samsung Galaxy S20 (SM-G981U / Snapdragon SM8250) Secure-Boot & Bootloader-Unlock Analysis

A full, evidence-backed reverse-engineering teardown of the bootloader-unlock
security model on a USA-variant Snapdragon Galaxy S20 (`SM-G981U`, firmware
`G981USQS1BTK2`, bootloader v1 / Nov-2020 patch), carried out on a device the
author legitimately owns.

The goal was twofold: **(1)** determine whether the bootloader of this
carrier-locked device can be unlocked by software, and **(2)** produce a
rigorous security-research write-up of the Samsung/Qualcomm secure-boot and
unlock chain.

> **Short answer:** No pure-software unlock is possible from the inputs an
> attacker (or owner) can write on this fused, secure-boot device. The
> authoritative lock state is anchored in hardware (RPMB + QFPROM fuses) behind
> an authenticated TrustZone path. This repository documents *exactly why*, at
> the level of individual functions and partition bytes, and maps every attack
> surface that was examined and ruled out.

---

## TL;DR findings

| Layer | Component | Result |
|---|---|---|
| Download-mode flash protocol | `Odin.pe` (ABL DXE) | Memory-corruption bugs found (see **C1**) but all gated behind the PIT/flash secure-check |
| Unlock / FRP / AVB decision | `LinuxLoader.pe` (ABL DXE) | Full unlock chain mapped; lock state written only via authenticated VaultKeeper → RPMB |
| Content authentication | `Odin.pe` SecAuth (`Sec_Auth_Odin.c`) | Textbook RSA-PKCS#1 with OEM root key; no reachable skip-branch |
| TZ credential vault | `vaultkeeper.mbn` trustlet | Android app-credential storage (not the unlock authority); RPMB + HMAC |
| TZ authenticated variables | `uefi_sec.mbn` (uefisecapp) | PKCS#7 / RSA with OEM key; no bypass |
| Live device state | EDL Firehose reads | Plaintext unlock gates **already open**, yet device stays locked → proves the real gate is signed/HW-backed |
| Live parser fuzzing | Firehose XML parser | No crash across malformed/oversized/edge inputs (clean negative) |

**The one genuinely soft input** — the `persistent` partition's plaintext
"OEM-unlock-allowed" byte and the `devinfo` `is_unlocked` byte — can be written
(demonstrated via the Firehose `patch` path on LUN3), **but changing them does
nothing**, because the authoritative state lives in the signed `secdata` blob
and RPMB, which override the plaintext values.

---

## Repository layout

```
s20_analysis_report/
├── README.md                     ← you are here
├── LICENSE                       ← GPL-3.0
├── docs/
│   ├── 01-unlock-flow.md         ← complete unlock decision chain, function by function
│   ├── 02-c1-pit-bug.md          ← the C1 PIT-parser OOB stack-write bug (detailed)
│   ├── 03-attack-surface.md      ← every attack angle examined and the verdict on each
│   ├── 04-vaultkeeper-model.md   ← VaultKeeper TZ trustlet + auth-policy table
│   ├── 05-live-edl-findings.md   ← live device reads + Firehose parser fuzzing results
│   └── 06-methodology.md         ← tools, environment, and how to reproduce the analysis
└── evidence/
    └── (hashes, offsets, and non-redistributable-artifact references)
```

---

## Scope, ethics, and legality

- The device analysed is **owned by the author**. Bootloader unlocking of a
  device you own is lawful in most jurisdictions; this repository does not
  distribute any Samsung/Qualcomm proprietary firmware, keys, or signed images.
- No private keys were recovered or are present. No signature was forged.
- The analysis is **defensive / educational** security research: it explains
  how a hardened secure-boot chain resists tampering, and documents negative
  results as rigorously as positive ones.
- Firmware binaries (`Odin.pe`, `LinuxLoader.pe`, `*.mbn`, partition dumps) are
  **not** included — they are Samsung copyright. Only addresses, offsets,
  decompiled-logic descriptions, hashes, and analysis are published.

---

## Key technical artifacts referenced (not redistributed)

| Artifact | SHA-256 (prefix) | Role |
|---|---|---|
| `Odin.pe` | `b6019dbd…` | ABL download-mode (Odin/LOKE) DXE module, AArch64 PE |
| `LinuxLoader.pe` | `42999619…` | ABL boot / unlock / FRP / AVB DXE module, AArch64 PE |
| `vaultkeeper.mbn` | `67297666…` | VaultKeeper TrustZone trustlet, ARM32 ELF |
| `uefi_sec.mbn` | (see docs) | uefisecapp TZ authenticated-variable service, ARM32 ELF |

---

## How to read this

Start with [`docs/01-unlock-flow.md`](docs/01-unlock-flow.md) for the big
picture (how a legitimate unlock actually works, end to end), then
[`docs/03-attack-surface.md`](docs/03-attack-surface.md) for the attack
analysis, and [`docs/02-c1-pit-bug.md`](docs/02-c1-pit-bug.md) for the one
real memory-corruption bug found.

---

## License

GPL-3.0. See [`LICENSE`](LICENSE). Use it, learn from it, build on it.
