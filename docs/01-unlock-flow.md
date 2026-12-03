# The Complete Bootloader-Unlock Decision Flow

This document maps, function by function, how the SM-G981U actually decides
whether to unlock its bootloader — reconstructed from decompilation of the ABL
modules `LinuxLoader.pe` and `Odin.pe` and the TrustZone trustlets, and
confirmed against live device state over EDL.

All addresses are file/virtual offsets inside the named module as loaded by the
analysis tooling (Ghidra 12.2 via REA for the AArch64 PE modules; rizin +
rz-ghidra for the ARM32 `.mbn` trustlets).

---

## 1. The two-part lock model

Samsung's Snapdragon unlock has **two conceptually separate pieces of state**:

1. **"OEM unlock allowed"** — the toggle in Developer Options. This gates
   *whether the unlock prompt is even offered*.
2. **"Unlocked / Unlock-critical"** — the actual device lock state consumed by
   Android Verified Boot (AVB).

The crucial finding of this project is that **(1) is read from a plaintext,
writable partition byte, but (2) is written only through an authenticated
TrustZone path into RPMB** — and additionally that the *effective* value of (1)
is overridden by a signed secure-state store. Writing the plaintext bytes
therefore changes nothing observable.

---

## 2. Reading "OEM unlock allowed" — plaintext

### `LinuxLoader.pe!FUN_0005e960` — the OEM-unlock-value reader

```c
FUN_0001df00("persistent", &part, &sz);   // open the "persistent" partition
read(part → buf, size);
FUN_0000f420(&oem_val, buf + size - 1, 1); // oem_val = LAST BYTE of persistent
// log: "[OEM]Oem unlock value is %d"
return oem_val;
```

### `LinuxLoader.pe!FUN_00056260` — fastboot/variable init (the `IsAllowUnlock` computation)

```c
open FRP ("persistent") partition → buf;
DAT_IsAllowUnlock = *(byte*)(buf + size - 1) & 1;   // last byte & 1
// log: "IsAllowUnlock is %d"
```

**Both read the last byte of the `persistent` partition, plaintext, unsigned.**
Live EDL read confirmed `persistent[size-1] == 0x01` → `IsAllowUnlock == 1`.

---

## 3. The download-mode unlock handler

### `LinuxLoader.pe!FUN_00065630` — "enter device unlock"

```c
state = read_lockstate();                 // FUN_00032a78
if (state == LOCKED) {
    print("enter device unlock:");
    show_confirm_ui();                     // FUN_00010f68  — Vol-Up / Vol-Down prompt
    wait_for_key();
    if (key == VOL_DOWN) { print("Stopped unlocking"); return; }
    // key == VOL_UP (confirm)
    if (FUN_0005ea98() == 0) {             // ← THE GATE
        print("Warning..!! OEM_UNLOCK flag is NOT set.");   // ← blocks here
    } else {
        FUN_00032c30(0, 1);                // ← DO THE UNLOCK
        print("flash unlock Success..!!");
    }
}
```

The on-device symptom (no unlock prompt / "OEM_UNLOCK flag is NOT set") maps
directly to the `FUN_0005ea98()` gate returning 0.

### `LinuxLoader.pe!FUN_0005ea98` — the gate

```c
if (DAT_cache == 0) FUN_0005ecc8();   // populate the cached OEM-unlock-allowed value
return DAT_cached_value;              // DAT_00303e38
```

`FUN_0005ecc8` is the sibling of the plaintext reader but — critically — the
*effective* value it yields did **not** match the plaintext `persistent` byte
on the live device (plaintext said allowed=1, yet the gate behaved as 0). This
is the fingerprint of an RMM / Knox-Guard "PRENORMAL" overlay or a
secure-storage read that overrides the plaintext value. See
[`05-live-edl-findings.md`](05-live-edl-findings.md).

---

## 4. Performing the unlock — authenticated, RPMB-backed

### `LinuxLoader.pe!FUN_00032c30(0, 1)` → `FUN_00032f90(1)`

```c
FUN_00032f90(1):
    DAT_IsUnlocked = 1;
    anti_rollback_count++ (cap 0x270);           // DAT_002f8d80
    FUN_0002a178(1, &lockstate_struct, 0x9a0);   // persist the state
```

### `LinuxLoader.pe!FUN_0002a178` — the persist call

```c
LocateProtocol(VB_PROTOCOL_GUID, &vb);   // GUID @ DAT_000dc380
vb->VBRwDevice(vb, write, buf, size);    // method at +8
// on failure logs: "VBRwDevice failed with: %r"
```

`VBRwDevice` is the **VaultKeeper read/write-device** entry. It routes into the
VaultKeeper TrustZone trustlet, which performs an **HMAC-authenticated RPMB
write** (`vkqsee_write_vault` → `write_entire_vault` → RPMB, keyed by a fused
RPMB key). See [`04-vaultkeeper-model.md`](04-vaultkeeper-model.md).

The unlock also triggers a userdata MasterClear wipe
(`recovery\n--wipe_data\n--reason=MasterClearConfirm`) and elsewhere blows the
Knox warranty QFPROM fuse (`tima_set_warranty_vio_fuse`).

---

## 5. Why the chain is unbreakable from software

```
          ┌─────────────────────────────────────────────────────────────┐
          │  persistent[last]&1  (PLAINTEXT, writable via EDL patch path) │  ← soft
          └───────────────┬─────────────────────────────────────────────┘
                          │  read by IsAllowUnlock / OEM reader
                          ▼
   FUN_0005ea98 gate  ──► but effective value is OVERRIDDEN by signed secdata / RMM state
                          │
            (Vol-Up) ─────┤ only if gate TRUE
                          ▼
   FUN_00032c30 → FUN_00032f90 → FUN_0002a178
                          │
                          ▼
   VB protocol  VBRwDevice  ──►  VaultKeeper TZ trustlet
                          │
                          ▼
   RPMB write (HMAC, FUSED KEY)   ← HARD: unforgeable without the fused RPMB key
```

- The plaintext byte is **necessary but not sufficient**, and in practice its
  effect is nullified by the signed override.
- The authoritative write goes through **RPMB with a hardware-fused HMAC key**,
  which no software in the pre-boot environment can forge.
- Content authentication (any image you try to flash) is **RSA-PKCS#1 against
  the OEM root key** — see [`03-attack-surface.md`](03-attack-surface.md).

This is a correctly-implemented hardware root-of-trust. The design has no
software-reachable seam that flips the real lock state.
