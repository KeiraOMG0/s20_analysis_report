# Live Device Findings — EDL Reads & Firehose Parser Fuzzing

All results here come from the physical device (`SM-G981U`) in Qualcomm EDL
(`05c6:9008`), driven by a signed Firehose programmer. These are the empirical
confirmations of the static analysis.

---

## 1. Live gate-input reads (read-only)

Using Firehose `read` of the relevant partitions:

| Partition | LUN | What was read | Value |
|---|---|---|---|
| `persistent` | 0 | last byte (the `IsAllowUnlock` source) | `0x01` → `&1 == 1` (**allowed**) |
| `devinfo` | 3 | byte `0x0D` (`is_unlocked`), magic `SAMANDR-BOOT!` | `0x01` (**unlocked flag set**) |
| `secdata` | 0 | header / structure | signed AArch64 ELF, Samsung Root CA + DMC certs, entropy ≈ 4.61 b/B |

### The decisive observation

**Both plaintext gate inputs already read "unlock allowed / unlocked"** — and
yet, on the running device:

- No bootloader-unlock prompt is offered.
- Custom/modified boot is rejected (`SECURE CHECK FAIL : BOOT`).

This is the empirical proof that **the plaintext bytes are not the authority**.
The effective decision comes from the signed `secdata` + RPMB-backed lock state
(reached via the VB protocol → VaultKeeper TZ → RPMB). This matches the static
chain exactly and is the central confirmed result of the project.

> Fingerprint interpretation: plaintext "allowed" + device-still-locked is
> consistent with a Knox-Guard / RMM **PRENORMAL** overlay or a secure-storage
> read in `FUN_0005ecc8` that supersedes the plaintext `persistent` byte.

---

## 2. Firehose write-surface probing

- **`program` / `ws` path:** sector-allowlisted; writes to the `devinfo` region
  were rejected (threshold observed near sector `0x2e0200`).
- **`patch` path:** looser guard. On the correct LUN (devinfo is **LUN3**), a
  single-byte patch **succeeded** and persisted:
  ```xml
  <patch SECTOR_SIZE_IN_BYTES="4096" byte_offset="13"
         physical_partition_number="3" size_in_bytes="1"
         start_sector="3846" value="1" filename="DISK"/>
  ```
- **Net effect:** none on lock state (see §1). The write is real; the authority
  ignores it.

**Minor finding worth noting for vendors:** the `program`/`ws` allowlist and the
`patch` guard are inconsistent — `patch` reaches a partition (`devinfo`) that
`program` refuses. On this device it is harmless (that partition isn't the
authority), but an inconsistent write-policy between two Firehose verbs is the
kind of gap worth tightening.

---

## 3. Firehose XML-parser fuzzing (live)

A safety-constrained fuzzer drove the live Firehose command parser with
malformed/oversized/edge control inputs, using the library's own connection
bring-up (Sahara → Firehose), and a `nop` liveness probe after every case.

**Safety invariants:** only parser/control XML was sent — **never**
`program`/`erase`/`patch`/`poke` against a real target. Full boot-critical
backups (xbl, abl, devinfo, persistent, vbmeta, vbmeta_samsung, secdata, both
GPTs) were taken first; md5s recorded in `evidence/`.

### Corpus and results

| Case | Input | Result | Liveness |
|---|---|---|---|
| `nop_baseline` | well-formed nop | resp=True | ALIVE |
| `unterminated_tag` | `<nop ` (no close) | resp={} (rejected) | ALIVE |
| `huge_attr` | 20 000-char attribute value | resp=True | ALIVE |
| `deep_nest` | 2 000-deep element nesting | resp=True | ALIVE |
| `bad_num_attr` | 24-digit numeric attribute | resp=False (rejected) | ALIVE |
| `neg_lun` | `physical_partition_number="-1"` | resp=True | ALIVE |
| `overflow_lun` | `physical_partition_number="4294967296"` | resp=True | ALIVE |
| `many_attrs` | 3 000 attributes on one tag | resp=True | ALIVE |
| `nop_recheck` | well-formed nop | resp=True | ALIVE |

**Result: clean negative.** The parser remained responsive across every case —
no crash, no reset, no hang. Oversized and malformed inputs were either parsed
without incident or cleanly rejected. No memory-corruption signature was
observed in the loader's Firehose XML parser.

This closes the last software-reachable parser surface we can exercise from the
host. The one place a fresh pre-auth bug could still hide — the **Sahara
command loop in the SM8250 PBL mask ROM** — is not in any firmware file and
cannot be read without pre-existing code execution.

---

## 4. What live tracing established overall

1. The plaintext unlock gates are already "open" yet ineffective → **authority
   is signed/HW-backed** (confirmed, central result).
2. The Firehose write policy has a minor `patch`-vs-`program` inconsistency →
   harmless here.
3. The Firehose XML parser does not crash under the fuzz corpus → **no
   host-reachable parser bug found**.
4. The remaining theoretical avenue (PBL Sahara, TZ monitor `tz.mbn`, or a
   hardware glitch/JTAG attack) is outside what software from the host can
   reach.
