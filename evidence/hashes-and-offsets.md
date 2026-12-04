# Evidence — Hashes, Offsets, and Live Captures

This file records verifiable identifiers for the analysis. **No proprietary
firmware is distributed here** — only hashes and offsets so a reader with their
own copy of the same firmware can confirm they are looking at the same bytes.

---

## Analyzed module hashes (SHA-256 prefixes)

| Module | SHA-256 (prefix) | Format |
|---|---|---|
| `Odin.pe` | `b6019dbd…` | AArch64 PE (ABL DXE) |
| `LinuxLoader.pe` | `42999619…` | AArch64 PE (ABL DXE) |
| `vaultkeeper.mbn` | `67297666…` | ARM32 ELF (TZ trustlet) |

## Live partition backups (md5, taken read-only via Firehose before fuzzing)

| Partition | Size | MD5 |
|---|---|---|
| `xbl` | 4 194 304 | `656ba4c9251f2813410c1c57b5e6682a` |
| `abl` | 4 194 304 | `04255183a9db607adbc0c2e5d7234777` |
| `devinfo` | 4 096 | `5e56b725a8556d339f492bcd75c7133d` |
| `persistent` | 524 288 | `2f5440ec409b6ce4f22f74330b0b4388` |
| `vbmeta` | 65 536 | `90f802e0ba020427e65789f7c7455a6e` |
| `vbmeta_samsung` | 65 536 | `3a47947ed8e656b520518b7691a6f065` |
| `secdata` | 32 768 | `2505c18bebd230ba753b51b2137c7210` |

(Both main and backup GPTs for LUN3 were also captured.)

## Live gate-state values read

| Source | Offset | Value |
|---|---|---|
| `persistent` last byte | `size-1` | `0x01` → `IsAllowUnlock & 1 = 1` |
| `devinfo` is_unlocked | `0x0D` | `0x01` |
| `devinfo` magic | `0x00` | `SAMANDR-BOOT!` |
| `secdata` magic | `0x00` | `\x7fELF` (signed AArch64 ELF, e_entry `0x808ff0`) |

## Key function addresses

### `LinuxLoader.pe`
| Address | Function | Role |
|---|---|---|
| `FUN_0005e960` | OEM-unlock-value reader | reads `persistent[last]` |
| `FUN_00056260` | fastboot/var init | computes `IsAllowUnlock` |
| `FUN_00065630` | device-unlock handler | the Vol-Up/Vol-Down prompt |
| `FUN_0005ea98` | the gate | returns effective OEM-unlock-allowed |
| `FUN_0005ecc8` | gate populator | consults authenticated state |
| `FUN_00032c30` → `FUN_00032f90` | unlock executor | sets state, anti-rollback |
| `FUN_0002a178` | VB-protocol persist | `VBRwDevice` → VaultKeeper → RPMB |

### `Odin.pe`
| Address | Function | Role |
|---|---|---|
| `FUN_00008040` | PIT parser | **C1** OOB stack write (loop `0x81c4`–`0x81f4`) |
| `FUN_00021d00` | PIT verifier | SecAuth before parse |
| `FUN_00018948` | SecAuth gate | RSA-PKCS#1; 2 callers (`0x4138`, `0x21d00`) |
| `FUN_00018f90` | RSA verify | `Sec_Auth_Odin.c` |
| `DAT_00186968` | policy table | 36 × `0x58`; authType@`+4`, name@`+0x28` |

### `vaultkeeper.mbn`
| Address | Function | Role |
|---|---|---|
| `0xf9604` (file `0xfc604`) | policy table | stride `0x11c`, keyed by Android client name |

### `uefi_sec.mbn`
| Address | Function | Role |
|---|---|---|
| `0x2178` | `AuthenticateVariable` | EFI_VARIABLE_AUTHENTICATION_2 verify |
| `0x8318` | `secpkcs7_verify_si` | PKCS#7 SignedInfo verify |
| `0xbbc4` | `gen_key_for_rpmb` | RPMB key provisioning |
| `0xbcc0` | `svc_uefi_auth_entry` | service entry |

## PIT (Partition Information Table) — `X1Q_USA_SINGLE.pit`

| Property | Value |
|---|---|
| File size | 12 156 bytes |
| Magic (`+0x00`) | `0x12349876` |
| Tag (`+0x08`) | `COM_TAR2` / `SM8250` |
| Partition count (`+0x04`) | 88 |
| Header size | `0x1c` |
| Entry stride | `0x84` (132 bytes) |
| Signature trailer | 512-byte RSA, at file offset `0x2d7c` |
| C1 index field | each entry `+0x1c` = LUN (values 0–3 in stock) |
| Entry `+0x24` | partition name (32 bytes) |

### Heimdall fail-open test (C1 gate confirmation)

- Probe: stock PIT, one byte changed — `MODEMST1` entry `+0x1c` LUN `0x00`→`0x08`
  at file offset `0x38`; stale signature left in place.
- `heimdall flash --repartition --pit probe.pit --logdump zeros.bin --no-reboot --resume`
- Device response: `Uploading PIT … ERROR: Failed to confirm end of PIT file
  transfer! PIT upload failed!`
- **On-device screen: `SECURE CHECK FAIL : PIT`** — matches the decompiled
  verifier string exactly. Nothing written; device stayed healthy.

## Firehose fuzz corpus (live, all cases → device remained ALIVE)

`nop_baseline`, `unterminated_tag`, `huge_attr` (20 000-char value),
`deep_nest` (2 000-deep), `bad_num_attr` (24-digit), `neg_lun` (`-1`),
`overflow_lun` (`4294967296`), `many_attrs` (3 000 attrs), `nop_recheck`.
Result: no crash / reset / hang.
