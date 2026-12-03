# Methodology & Reproduction

How the analysis was performed, the tools used, and how a reader could reproduce
the work on their own legitimately-owned device and firmware.

---

## Target

- **Device:** Samsung Galaxy S20, model `SM-G981U` (USA Snapdragon variant)
- **SoC:** Qualcomm Snapdragon 865 / SM8250
- **Firmware:** `G981USQS1BTK2` (bootloader v1, November 2020 security patch)
- **Lock state:** OEM-locked, carrier-locked; owned by the analyst

## Firmware acquisition

Stock firmware obtained through normal channels (a full `AP`/`BL`/`CP`/`CSC`
tarball). Components extracted with standard open tooling:

- `BL` tarball → `xbl.elf`, `abl.elf`, `pit`, etc. (LZ4-decompressed where
  needed).
- `abl.elf` → the EDK2 FV → individual DXE modules (`Odin.pe`,
  `LinuxLoader.pe`, …) by walking the firmware-volume/FFS structure.
- TrustZone images (`tz.mbn`, `vaultkeeper.mbn`, `uefi_sec.mbn`) are Qualcomm
  signed MBN ELFs — code is plaintext with symbols.

## Static analysis tooling

| Target class | Format | Tool |
|---|---|---|
| `Odin.pe`, `LinuxLoader.pe` | AArch64 PE (TE/PE32+) | Ghidra 12.2 via **REA** MCP |
| `vaultkeeper.mbn`, `uefi_sec.mbn`, `xbl.elf` | ARM32 ELF | **rizin 0.8.2** + **rz-ghidra** (`pdg`) |

> **Note — a real tooling constraint:** the REA/Ghidra configuration available
> on the analysis host accepts PE/MZ (and 6502) but **rejects ARM ELF**
> (`target_format_unsupported`). The AArch64 PE modules analyse cleanly in REA;
> the ARM32 `.mbn` trustlets were done with rizin + rz-ghidra on a Linux host.
> This split is why some docs cite Ghidra-style `FUN_xxxx` names and others cite
> rizin `sym.*` / `fcn.*` names.

### Decompilation workflow

1. Open the module; let auto-analysis run.
2. Seek functions **by address** (not symbol) where symbol resolution is
   unreliable — rz-ghidra occasionally mis-seeks a symbol to a neighbouring
   stub; always cross-check the address from the function listing (`afl`).
3. Follow the call graph from string anchors (`"IsAllowUnlock is %d"`,
   `"flash unlock Success..!!"`, `"Pit Verification failed"`,
   `"VBRwDevice failed with: %r"`, etc.) to the decision functions.
4. Confirm data-flow by reading the disassembly, not just pseudocode, at every
   security-critical branch.

## Live / dynamic tooling

- **Qualcomm EDL** (`05c6:9008`) with a signed Firehose programmer
  (`*_prog_firehose_ddr.elf`).
- `bkerler/edl` (edlclient) Python library for Sahara + Firehose.
- Custom Python harness driving `firehose.cmd_rawxml` / `xmlsend` for the
  parser fuzzing, with a `cmd_nop` liveness probe between cases, hooked into the
  library's own `firehose.connect()` bring-up.

### Safety rules observed

- Full read-only backup of all boot-critical partitions **before** any
  write/fuzz, with md5s recorded.
- Fuzzing targeted only the **parser** (control commands); never
  `program`/`erase`/`patch`/`poke` against a real partition.
- Liveness-checked after every case so a crash would be caught (and EDL
  re-entry is automatic/recoverable).

## Reproducing this

On your own device + firmware:

1. Extract the DXE modules and trustlets as above.
2. Load `LinuxLoader.pe` and search for the strings in §3 above; the unlock
   decision chain unspools from `IsAllowUnlock` / `flash unlock Success`.
3. Load `Odin.pe` and locate `FUN_00018948` (SecAuth) and its two callers to see
   the content-auth gate; the PIT parser is the C1 function.
4. In EDL, read `persistent[last]`, `devinfo[0x0D]`, and `secdata` to observe
   the live gate state.

## Honesty / limitations

- **C1 was initially mis-assessed as pre-auth.** A live experiment (identical
  `SECURE CHECK FAIL : PIT` for clean and poisoned PITs) corrected this: the PIT
  signature check runs first. The correction is documented in
  [`02-c1-pit-bug.md`](02-c1-pit-bug.md).
- **A VaultKeeper hypothesis was wrong** and was corrected on evidence (see
  [`04-vaultkeeper-model.md`](04-vaultkeeper-model.md)).
- `tz.mbn` (the ~4 MB EL3 monitor) was **not** deep-dived; it is the least
  likely place for an OEM-unlock bug but remains unaudited.
- No private keys, signed images, or Samsung/Qualcomm proprietary binaries are
  included in this repository.
