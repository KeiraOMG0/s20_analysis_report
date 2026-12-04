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

## 5. Confirmed against the real signed PIT

The genuine signed PIT for this device (`X1Q_USA_SINGLE.pit`, 12 156 bytes)
confirms the layout and the C1 field exactly:

```
0x0000  header            0x1c bytes (magic 0x12349876, "COM_TAR2", "SM8250", count=88)
0x001c  88 entries        88 × 0x84 = 0x2d60 bytes
0x2d7c  RSA signature     512-byte trailer
        total             12 156 bytes
```

- The C1 index field — each entry's `+0x1c` — holds the **LUN / physical-
  partition number**. In the stock signed PIT it only ever takes the values
  **0, 1, 2, 3** (the device's four UFS LUNs), distributed 41 / 4 / 4 / 39
  across the 88 entries.
- `local_130` has **8 slots** (indices 0–7). It is a per-LUN partition tally.
  Legitimate data never overflows it.
- To reach the OOB you need `+0x1c ≥ 8`; to overwrite the saved return address
  (array index `0x4a` = 74) you need `+0x1c = 74`. **Any** such change
  invalidates the RSA-2048 signature over the entry region.

## 6. Why it is NOT pre-auth reachable (the gate) — confirmed two ways

The static read initially suggested the parser ran before authentication.
**Two independent live experiments disproved that.**

### 6.1 EDL experiment

- A baseline (well-formed) PIT and a poisoned PIT with an out-of-range index
  were both submitted to the device.
- **Both produced identical behaviour** — `SECURE CHECK FAIL : PIT` in both
  cases; the poisoned parse was never reached.

### 6.2 Heimdall fail-open test (definitive)

To rule out a "fail-open" implementation (where the check logs an error but
continues to parse anyway), a minimal probe was built: the **stock signed PIT
with exactly one byte changed** — the `MODEMST1` entry's `+0x1c` LUN field from
`0x00` to `0x08` (file offset `0x38`) — leaving the now-stale RSA signature in
place. A safe zero payload targeted `logdump` (a pure crash-log scratch
partition) so that an unexpected fail-open would be harmless.

```
$ heimdall flash --repartition --pit probe.pit --logdump zeros.bin --no-reboot --resume
...
Uploading PIT
ERROR: Failed to confirm end of PIT file transfer!
ERROR: PIT upload failed!
```

**On-device result:** the phone's download-mode screen displayed
**`SECURE CHECK FAIL : PIT`** — the exact string emitted by the decompiled
verifier. The device **rejected the modified PIT during upload**, before any
repartition or partition write occurred, and remained healthy in download mode.
A single flipped byte is enough to fail the check.

This is end-to-end proof: the model predicted the verdict from the
disassembly, and the silicon produced that precise string in response to a
one-byte modification.

### The verifier

The verifier is `Odin.pe!FUN_00021d00`:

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

## 6.3 Could a *valid* PIT ever reach the bug? (the catch-22)

A natural follow-up: since the signature check only blocks *modified* PITs,
could the *stock, validly-signed* PIT reach an out-of-bounds index? No — and the
two halves of the reason form a clean catch-22:

- **Valid PIT:** passes the signature check and reaches the loop — but its
  `+0x1c` LUN fields only ever hold `0–3`, all inside the 8-slot array. No
  overflow.
- **Poisoned PIT** (`+0x1c ≥ 8`): fails the signature check and the loop never
  runs. No overflow.

There is no PIT that *both* passes authentication *and* carries an
out-of-bounds index.

### Is there an auth-skip path?

Reading the verifier `FUN_00018948` fully, there **is** a branch that returns
success without any crypto:

```c
authType = policy_lookup(name);        // FUN_00019590, keyed by partition name
if (authType == 0) {
    log("This image doesn't check a signing..(%a)");
    return 0;                           // SUCCESS, no signature verified
}
```

But `authType` is **not attacker-controlled** — it is a fixed property of the
firmware's per-partition policy table (`DAT_00186968`, 36 entries), selected by
the partition name. We enumerated the whole table:
[**no entry uses authType 0**](03-attack-surface.md#b1-per-partition-auth-policy-table);
the PIT resolves to authType `0x0a` (RSA-enforced). The skip branch is
unreachable for any real partition.

The remaining guards confirm there is no wrap/skip: a too-small size
(`< 0x100`) is rejected, a too-large size (`≥ 0x20000001`) is rejected, the
SignerV2 header must parse, and only then does the real RSA check
(`FUN_00018f90(buf, size-0x100, sig, …)`) run. Crucially, the signed length is
`count·0x84 + 0x21c`, where `count` is the header field that *also* bounds the
parser loop **and is itself inside the signed region** — so the "parsed count"
and the "signed count" are the same bytes, and those bytes are signed. No
length-confusion desynchronization is possible.

**Conclusion:** C1 is provably unreachable on this device — confirmed from the
disassembly (parser + both verifier functions), from the real signed-PIT data,
and from the device itself.

## 7. Status

- **Severity (if reachable):** high — controllable OOB stack write with
  canary-bypassing return-address overwrite in EL1 pre-boot context.
- **Actual exploitability on this device:** none — gated by `FUN_00018948`
  signature verification.
- **Vendor relevance:** The bug would matter on any build/variant where the
  same parser runs on *unauthenticated* PIT data (e.g. an engineering/unfused
  unit, or a variant that defers the PIT check). Not the case here.
