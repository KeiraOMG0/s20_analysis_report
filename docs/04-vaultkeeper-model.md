# VaultKeeper — the TrustZone Lock-State Authority

"VaultKeeper" refers to **two distinct things** in this platform, and
conflating them is a common mistake. This project disambiguated them with
decompilation.

---

## 1. VaultKeeper the ABL gate (`Odin.pe!FUN_00018948`)

Inside the ABL download-mode module, `FUN_00018948` is the **content-auth gate**
— the function every flash path calls to signature-check an image before it is
written. It has exactly **two callers**:

- `FUN_00004138` — the main flash handler.
- `FUN_00021d00` — the PIT verifier.

It implements RSA-PKCS#1 verification (`FUN_00018f90`, `Sec_Auth_Odin.c`)
against a firmware-resident OEM key. This is covered in
[`03-attack-surface.md`](03-attack-surface.md) section B.

## 2. VaultKeeper the TrustZone trustlet (`vaultkeeper.mbn`)

A separate ARM32 TrustZone application (`vaultkeeper.mbn`, plaintext ELF with
full symbols). Initial hypothesis: *this is the authority that stores the
bootloader-unlock bit.* **That hypothesis was tested and proven wrong.**

### What it actually is

Dumping its policy table (vaddr `0xf9604`, file `0xfc604`, stride `0x11c`)
showed it is keyed by **Android client/process names**, not partitions or boot
state:

```
com.samsung.android.*          (various Samsung system apps)
com.android.phone
system_server
...
```

Key functions:

| Symbol | Role |
|---|---|
| `process_vault_cmd` | command dispatcher |
| `getVaultNameByClientName` | map Android caller → vault slot |
| `check_write_protection` | per-client write policy |
| `write_entire_vault` / `vkqsee_read_vault` / `vkqsee_write_vault` | RPMB-backed persistence |

**Conclusion:** `vaultkeeper.mbn` is Samsung's **Android application
credential-storage vault** (the TZ backing for Knox/keystore-style per-app
secrets). It is *not* the bootloader-unlock decision authority.

### The correction (methodology note)

This is logged honestly because it matters: the initial lead was wrong, the
policy-table dump disproved it, and the investigation was redirected to
`LinuxLoader.pe` — which *is* where the unlock authority lives. Chasing the
wrong trustlet and then correcting on evidence is the normal shape of RE work.

---

## 3. The actual unlock-state path (the "VB protocol")

The real authority is reached from `LinuxLoader.pe!FUN_0002a178`:

```
LinuxLoader: FUN_0002a178
   └─ LocateProtocol("VB protocol", GUID @ DAT_000dc380)
        └─ vb->VBRwDevice(...)        ; method at +8
             └─ (TrustZone) read/write the authenticated lock-state record
                  └─ RPMB write, HMAC-keyed with the hardware-fused RPMB key
```

The lock/unlock state is therefore persisted in **RPMB** (Replay-Protected
Memory Block) under an **HMAC computed with a key fused into the SoC**. The
pre-boot environment can *request* a write through the authenticated protocol
(when the device is legitimately unlockable), but it cannot **forge** the RPMB
authentication, cannot replay an old block (RPMB has a write counter), and
cannot read or reconstruct the fused key.

### Why `secdata` matters too

The live reads found `secdata` is a **signed AArch64 ELF blob** (Samsung Root CA
certs embedded, structured-not-encrypted entropy ~4.6 bits/byte). It holds
authenticated secure-state that the ABL gate (`FUN_0005ecc8`) consults. Because
it is signed, any edit breaks verification — which is why flipping the plaintext
`persistent`/`devinfo` bytes has no effect: the signed `secdata` (and RPMB)
carry the authoritative value and override the plaintext.

---

## 4. uefisecapp (`uefi_sec.mbn`) — the authenticated-variable backbone

The uefisecapp trustlet provides the **UEFI authenticated-variable** service
that underpins secure-state variables:

| Symbol | Role |
|---|---|
| `AuthenticateVariable` | verify an `EFI_VARIABLE_AUTHENTICATION_2` write |
| `secpkcs7_verify_si` / `secpkcs7_pubkey_verify` | PKCS#7 SignedInfo verification |
| `qsee_rsa_verify_signature` | RSA primitive |
| `gen_key_for_rpmb` | derive/provision the RPMB key |
| `TzVariablePolicyCheck` / `…Disable` / `…Lock` | per-variable policy |

`AuthenticateVariable` does a thorough job: it validates the auth-descriptor
(cert type `0x200`, revision `0xef1`, PKCS#7 GUID via `CompareGuid`, size bounds
`≥0x18` and `≤ in−0x10`), then runs `check_pkcs7_format` → PKCS#7 verify → RSA
against the OEM key. There is no unsigned path that sets a security-relevant
variable.

---

## Bottom line

The bootloader-unlock authority is an **HMAC/RPMB record behind an authenticated
TrustZone protocol**, with a **signed `secdata`** secure-state overlay and
**OEM-signed UEFI variables** for anything variable-backed. Every one of these
is anchored to a hardware-fused key. None of them can be flipped by writing a
partition we control.
