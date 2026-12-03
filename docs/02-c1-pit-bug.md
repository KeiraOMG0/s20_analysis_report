# C1 — PIT-Parser Out-of-Bounds Stack Write (`Odin.pe`)

A genuine memory-corruption vulnerability in the Odin (LOKE) download-mode PIT
(Partition Information Table) parser of `Odin.pe`. It is a real, controllable
out-of-bounds stack write with return-address overwrite potential — **but it is
gated behind the PIT signature check**, so on a locked, secure-boot device it is
not reachable pre-authentication. It is documented here as a complete,
verified finding and as an illustration of the methodology.

---

## 1. Location

- **Vulnerable function:** `Odin.pe!FUN_00008040` (the PIT parser, ~`PitUpdate.c`)
- **Call site:** `bl` at `0x61c8`, return address `0x61cc`
- **OOB loop:** `0x81c4`–`0x81f4`

## 2. The bug

Reconstructed loop:

```c
// local_130 is a uint[8] array on the stack (base established at sp+0xcd0)
// local_f4 is an attacker-controlled index read from the PIT entry (entry+0x1c)
for (uVar14 = 0; uVar14 < local_84 /* partition_count */; uVar14++) {
    FUN_0000bb34(auStack_110, puVar29, 0x84);   // copy one 0x84-byte PIT entry
    puVar29 += 0x84;
    local_130[local_f4]++;                       // <-- OOB: local_f4 UNBOUNDED
}
```

`local_130` is a fixed 8-element (`uint[8]`) array, but `local_f4` — the index —
is taken directly from an attacker-controlled field at offset `+0x1c` of each
PIT entry, **with no bounds check**. The statement
`local_130[local_f4]++` therefore performs:

```
*(u32*)(inner_SP + 0xcd0 + index*4) += partition_count;
```

for an attacker-chosen `index` and an attacker-chosen increment
(`partition_count`, the PIT header field at `+4`).

## 3. Exploitability geometry

From the function prologue:

```
stp x29, x30, [sp, #0x50]   ; saves return address at outer_SP + 0x58
sub sp, sp, #0xda0          ; inner frame
```

Working in units of the 4-byte array stride from the `local_130` base
(`inner_SP + 0xcd0`):

| Target | Index (`local_f4`) |
|---|---|
| Saved return address (`x30`) | `0x4a` |
| Stack canary | `0x32` |

Because the return-address slot and the canary live at **distinct** indices, an
attacker can target the saved return address **without disturbing the canary**,
defeating the stack-cookie mitigation. The write is an *add* of
`partition_count` (attacker-controlled, the PIT header `+4` field), giving
substantial control over the final value written.

## 4. PIT wire format (as parsed)

```
offset  field
0x00    magic              = 0x12349876
0x04    partition_count    (also the loop bound AND the add-delta)
0x08    "COM_TAR2"
0x18    type flag (nonzero)
0x1c    first entry; entries are 0x84 bytes each
        within each entry, offset +0x1c = the attacker index used in local_130[index]++
```

(`DAT_0006cd27 = "UFS"` is referenced in the surrounding storage-type handling.)

## 5. Why it is NOT pre-auth reachable (the gate)

The static read initially suggested the parser ran before authentication. A
**live on-device experiment** disproved that:

- A baseline (well-formed) PIT and a poisoned PIT with an out-of-range index
  were both submitted to the device.
- **Both produced identical behaviour** — the device returned
  `SECURE CHECK FAIL : PIT` in both cases and never reached the poisoned parse.

This proves the **PIT signature check runs *before* the vulnerable parse**. The
verifier is `Odin.pe!FUN_00021d00`:

```c
FUN_0000bb34(hdr, pit, 0x1c);                 // copy 0x1c-byte header
size = count * 0x84 + 0x21c;
FUN_00018948(..., pit, size, 1, 3);           // SecAuth over the whole PIT
// on failure: "Pit Verification failed"
```

Since `FUN_00018948` (the RSA-PKCS#1 SecAuth, keyed by the OEM root) must pass
before the parser executes, and the attacker cannot sign a malformed PIT, **C1
is unreachable on a locked device**. The earlier "pre-auth" claim was corrected
after this test — a point worth recording as part of honest methodology.

## 6. Status

- **Severity (if reachable):** high — controllable OOB stack write with
  canary-bypassing return-address overwrite in EL1 pre-boot context.
- **Actual exploitability on this device:** none — gated by `FUN_00018948`
  signature verification.
- **Vendor relevance:** The bug would matter on any build/variant where the
  same parser runs on *unauthenticated* PIT data (e.g. an engineering/unfused
  unit, or a variant that defers the PIT check). Not the case here.
