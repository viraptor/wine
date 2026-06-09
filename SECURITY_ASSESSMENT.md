# Wine Security Assessment

**Branch:** `claude/security-assessment-L6rwg`
**Date:** 2026-06-09
**Scope:** Whole repository, prioritised by user-reachable attack surface.

This report captures two rounds of adversarial review. Every finding below was
re-read against the actual source. Agent-produced leads that did **not** survive
verification are recorded in the "Unsuccessful paths" section so they are not
re-investigated next round.

---

## 1. Methodology

Wine is ~2.66 M lines of C, so a line-by-line audit is infeasible. I focused on
the surfaces where a Wine *user* is most likely to meet hostile input:

- **Loaders** (`loader/preloader.c`, `loader/main.c`) — first code to run;
  manipulates process layout and environment.
- **wineserver IPC** (`server/`) — handles structured, variable-size requests
  from every Wine client in the session.
- **File-format parsers** (`dlls/gdi32/enhmetafile.c`, `dlls/windowscodecs/`,
  `dlls/dwrite/opentype.c`, `dlls/win32u/freetype.c`) — parse untrusted bytes
  reaching Wine through opened documents, installed fonts, or embedded images.
- **Network / protocol clients** (`dlls/wininet`, `dlls/winhttp`,
  `dlls/rpcrt4`).
- **ASN.1 / X.509 / CMS** (`dlls/crypt32/decode.c`) — hand-written decoder
  reachable from Authenticode signature checks, SChannel certificate
  validation, and any explicit `CryptDecodeObjectEx` call.

For each surface a narrow adversarial sub-agent produced leads, then **every
claim was verified against the code** before being reported. The sub-agents'
false-positive rate was roughly 50 %, which is why each finding records its
verification and the rejected leads are listed explicitly.

---

## 2. Confirmed findings

| # | Severity | Location | Class | Trigger |
|---|----------|----------|-------|---------|
| 2.1.1 | HIGH (32-bit) / MED (64-bit) | `gdi32/enhmetafile.c` Poly*16 handlers | int overflow → heap overflow / OOB read | open `.emf` |
| 2.1.2 | HIGH | `gdi32/enhmetafile.c:1975` `EMR_ALPHABLEND` | length-controlled heap overflow | open `.emf` |
| 2.1.3 | MED | `gdi32/enhmetafile.c:1199` `EMR_STRETCHDIBITS` etc. | unchecked offset → OOB read | open `.emf` |
| 2.2 | HIGH | `crypt32/decode.c:136` & `:176` | off-by-one in ASN.1 length → OOB read | malicious cert / signed PE / CMS |
| 2.3 | MED (32-bit) | `crypt32/decode.c:714,752` `CRYPT_AsnDecodeArray` | int overflow → heap overflow | large CMS / cert |
| 2.4 | MED (32-bit) | `dwrite/opentype.c:3125` sbix | int overflow bypasses bound check → OOB read | load font (sbix) |
| 2.5 | LOW | `loader/preloader.c:1419` `WINEPRELOADRESERVE` | env-controlled mmap | local layout primitive / DoS |

---

### 2.1 [HIGH] EMF record playback — integer overflows and unchecked offsets

**File:** `dlls/gdi32/enhmetafile.c`
**CWE:** CWE-190 (integer overflow), CWE-125 (OOB read), CWE-787 (OOB write)
**Reachability:** Any Wine program rendering an `.emf` — image viewers, Office
viewers, RTF/DOCX readers, shell thumbnailers for graphics content. EMF is a
common embedded-image format inside Office documents, so the file does not have
to arrive as a bare `.emf`.

The outer enumerator validates that each record's `emr->nSize` fits inside the
metafile (`enhmetafile.c:2543-2545`):

```c
if (offset + 8 > emh->nBytes ||
    offset > offset + emr->nSize ||
    offset + emr->nSize > emh->nBytes)
{
    WARN("record truncated\n");
    break;
}
```

That gate is correct. The problem is that the per-record handlers in
`PlayEnhMetaFileRecord` then trust each record's **internal** count/offset
fields without re-validating them against `emr->nSize`.

#### 2.1.1 Poly\*16 integer overflow → heap overflow (32-bit)

```c
// enhmetafile.c:1057 — same pattern at 1073, 1089, 1105, 1121,
//                       1137, 1155, 1174
case EMR_POLYGON16:
{
    const EMRPOLYGON16 *pPoly = (const EMRPOLYGON16 *)mr;
    POINT *pts = HeapAlloc( GetProcessHeap(), 0,
                            pPoly->cpts * sizeof(POINT) );   // (A)
    DWORD i;
    for(i = 0; i < pPoly->cpts; i++)                          // (B)
    {
        pts[i].x = pPoly->apts[i].x;
        pts[i].y = pPoly->apts[i].y;
    }
    Polygon(hdc, pts, pPoly->cpts);
    HeapFree( GetProcessHeap(), 0, pts );
    break;
}
```

`pPoly->cpts` is a `DWORD` read straight from the file (`include/wingdi.h:2519`:
`EMRPOLYGON16 { EMR emr; RECTL rclBounds; DWORD cpts; POINTS apts[1]; }`).
`sizeof(POINT) == 8`.

- **32-bit Wine:** allocation (A) is computed in 32-bit `size_t`. With
  `cpts = 0x20000001`, `cpts * 8` wraps to `8`, so `HeapAlloc` returns an
  8-byte chunk. Loop (B) then writes `cpts` POINT structures
  (`0x20000001 × 8` bytes) of attacker-controlled coordinate data. This is a
  **length-controlled heap buffer overflow → RCE primitive.**
- **64-bit Wine:** the multiply is 64-bit and does not wrap, but loop (B)
  still reads `pPoly->apts[i]` for `i` far beyond the record — `apts` is bounded
  only by `emr->nSize`, while `cpts` is independent. Result is an OOB read that
  flows into the rendered output (info disclosure) or crashes on an unmapped
  page.

Repeats verbatim for `EMR_POLYLINE16` (`:1073`), `EMR_POLYLINETO16` (`:1089`),
`EMR_POLYBEZIER16` (`:1105`), `EMR_POLYBEZIERTO16` (`:1121`),
`EMR_POLYPOLYGON16` (`:1137`), `EMR_POLYPOLYLINE16` (`:1155`) and
`EMR_POLYDRAW16` (`:1174`). The POLYPOLY variants are worse: the points pointer
is computed as `pPolyPoly->aPolyCounts + pPolyPoly->nPolys` (`:1143`,`:1161`)
with `nPolys` also unchecked, so even the source pointer can be pushed out of
the record.

#### 2.1.2 `EMR_ALPHABLEND` — length-controlled heap overflow

```c
// enhmetafile.c:1975-2013
case EMR_ALPHABLEND:
{
    const EMRALPHABLEND *pAlphaBlend = (const EMRALPHABLEND *)mr;
    ...
    const BITMAPINFO *pbi =
        (const BITMAPINFO *)((const BYTE *)mr + pAlphaBlend->offBmiSrc);  // (1)
    void *bits;
    DIBSECTION dib;
    DWORD copy_size;
    ...
    hBmp = CreateDIBSection(hdc, pbi, pAlphaBlend->iUsageSrc, &bits, NULL, 0); // (2)
    GetObjectW(hBmp, sizeof(dib), &dib);
    copy_size = min(dib.dsBmih.biSizeImage, pAlphaBlend->cbBitsSrc);           // (3)
    memcpy(bits, (const BYTE *)mr + pAlphaBlend->offBitsSrc, copy_size);       // (4)
    ...
}
```

Three independent attacker-controlled inputs combine:

1. `offBmiSrc` (1) selects where the BITMAPINFO is read from inside the record.
2. `CreateDIBSection` (2) sizes the destination buffer `bits` from the bitmap
   **geometry** (`biWidth × biHeight × bpp`).
3. `biSizeImage` and `cbBitsSrc` are **separate** header/record fields. They are
   not validated against geometry, so the `min()` at (3) is computed from two
   attacker-controlled values.

Setting tiny geometry (`biWidth = biHeight = 1`, `bpp = 8` → `bits` is a few
bytes) together with a large `biSizeImage` and large `cbBitsSrc` makes
`copy_size` large, and the `memcpy` at (4) writes attacker-controlled bytes far
past the small `bits` allocation — a clean, length-controlled heap overflow. The
`offBitsSrc` source offset is also unchecked, so the copied bytes can be sourced
from beyond the record as well.

#### 2.1.3 `EMR_STRETCHDIBITS` / `EMR_STRETCHBLT` — unchecked source offsets

```c
// enhmetafile.c:1199-1217
case EMR_STRETCHDIBITS:
{
    const EMRSTRETCHDIBITS *pStretchDIBits = (const EMRSTRETCHDIBITS *)mr;
    StretchDIBits(hdc, ...,
        (const BYTE *)mr + pStretchDIBits->offBitsSrc,                      // unchecked
        (const BITMAPINFO *)((const BYTE *)mr + pStretchDIBits->offBmiSrc), // unchecked
        pStretchDIBits->iUsageSrc, pStretchDIBits->dwRop);
    break;
}
```

`offBitsSrc` and `offBmiSrc` are added to the record base with no bound against
`emr->nSize`. A record claiming `offBmiSrc = 0x10000000` produces a pointer
`0x10000000` bytes past the mapped metafile; the downstream `StretchDIBits` /
`CreateDIBitmap` reads structured data from there → OOB read (info disclosure or
crash). Same pattern in `EMR_STRETCHBLT` (`:1961`).

#### Suggested remediation (whole class)

Add a record-relative bounds helper and call it at every handler entry, e.g.:

```c
/* ok if [field_off, field_off+count*elem) lies entirely within this record */
static BOOL emr_in_record(const ENHMETARECORD *mr, DWORD field_off,
                          DWORD count, DWORD elem)
{
    DWORD bytes;
    if (count && elem > (UINT_MAX - field_off) / count) return FALSE; /* overflow */
    bytes = field_off + count * elem;
    return bytes <= mr->nSize;
}
```

Use it to bound `cpts`/`nPolys` before allocation and to validate `offBitsSrc`,
`offBmiSrc`, `cbBitsSrc`, `offBits + cbBits <= nSize` for the blit records. The
allocations should also be done with an overflow-checked multiply
(`count * sizeof(POINT)` in `size_t` with an explicit guard).

---

### 2.2 [HIGH] ASN.1 length validation off-by-one — core primitive

**File:** `dlls/crypt32/decode.c`
**Functions:** `CRYPT_GetLengthIndefinite` (`:124`), used by `CRYPT_GetLen`
(`:192`) and therefore by **every** ASN.1 decoder in crypt32.
**CWE:** CWE-193 (off-by-one), CWE-125 (OOB read).
**Reachability:** Authenticode signature verification on a PE/installer, HTTPS
server-certificate validation via SChannel, `.cer`/`.crl` files opened through
the shell, any application call to `CryptDecodeObjectEx` on attacker data. This
is the most broadly reachable issue in the report.

#### Short-form length (length octet ≤ 0x7f)

```c
// decode.c:134
else if (pbEncoded[1] <= 0x7f)
{
    if (pbEncoded[1] + 1 > cbEncoded)          // (*) should be +2
    {
        SetLastError(CRYPT_E_ASN1_EOD);
        ret = FALSE;
    }
    else
    {
        *len = pbEncoded[1];
        ret = TRUE;
    }
}
```

The decoded TLV consumes `1 (tag) + 1 (length octet) + dataLen` bytes, but the
guard at `(*)` only accounts for `length octet + 1` — it forgets that the tag
byte was also consumed. With a buffer of size `N`, `pbEncoded[1] == N-1` passes
validation, and the caller then consumes `N+1` bytes → **1-byte OOB read.**

#### Long-form length (length octet > 0x80)

```c
// decode.c:152-186
else
{
    BYTE lenLen = GET_LEN_BYTES(pbEncoded[1]);   // e.g. 5 when pbEncoded[1]==0x84
    if (lenLen > sizeof(DWORD) + 1) { ...CRYPT_E_ASN1_LARGE... }
    else if (lenLen + 2 > cbEncoded) { ...CRYPT_E_ASN1_CORRUPT... }
    else
    {
        DWORD out = 0;
        pbEncoded += 2;
        while (--lenLen)                          // decrements lenLen to 0
        {
            out <<= 8;
            out |= *pbEncoded++;
        }
        if (out + lenLen + 1 > cbEncoded)         // (**) lenLen is now 0!
        {
            SetLastError(CRYPT_E_ASN1_EOD);
            ret = FALSE;
        }
        else
        {
            *len = out;
            ret = TRUE;
        }
    }
}
```

The intent at `(**)` is to ensure `tag + length-prefix-bytes + out <= cbEncoded`.
But `lenLen` was decremented to `0` inside the `while` loop, so the check
collapses to `out + 1 > cbEncoded`. For a 4-byte length encoding (leading
`0x84`), the true header cost is `tag(1) + lead(1) + 4 = 6` bytes, but only `1`
is accounted for → the decoder accepts `out` up to `cbEncoded - 1` when the real
limit is `cbEncoded - 6`. **Up to 5-byte OOB read.**

#### Reaching a memory-disclosure primitive — `CRYPT_AsnDecodeDerBlob`

```c
// decode.c:795-829
static BOOL CRYPT_AsnDecodeDerBlob(const BYTE *pbEncoded, DWORD cbEncoded, ...)
{
    DWORD dataLen;
    if ((ret = CRYPT_GetLen(pbEncoded, cbEncoded, &dataLen)))
    {
        BYTE lenBytes = GET_LEN_BYTES(pbEncoded[1]);
        ...
        blob->cbData = 1 + lenBytes + dataLen;
        if (blob->cbData)
        {
            ...
            memcpy(blob->pbData, pbEncoded, blob->cbData);   // reads past cbEncoded
        }
    }
}
```

`dataLen` is the over-permitted length. `blob->cbData = 1 + lenBytes + dataLen`
therefore exceeds the real input by 1–5 bytes, and the `memcpy` copies those
out-of-bounds bytes into `blob->pbData`, which is handed back to the caller and
frequently re-emitted (e.g. as a re-encoded blob, certificate field, or
attribute value) — a usable **information-disclosure** primitive that leaks
adjacent heap memory into parsed certificate structures.

Trigger is trivial: deliver a DER object that is truncated by a few bytes,
through any of the entry points above (a PKCS#7 envelope in a signed installer,
a server certificate, a `.cer`).

#### Suggested remediation

Two-line fix in the primitive, benefiting every decoder:

```c
// short form
if (pbEncoded[1] + 2 > cbEncoded) { ...EOD... }

// long form: keep the original length-byte count
BYTE lenLen = GET_LEN_BYTES(pbEncoded[1]);
BYTE hdrLen = lenLen;                       /* tag(1) + lead(1) + (lenLen-1) value bytes = lenLen+1 */
...
while (--lenLen) { out <<= 8; out |= *pbEncoded++; }
if (out + hdrLen + 1 > cbEncoded) { ...EOD... }
```

---

### 2.3 [MEDIUM, 32-bit] `CRYPT_AsnDecodeArray` size accumulation/multiply overflow

**File:** `dlls/crypt32/decode.c:616-779`
**CWE:** CWE-190 → CWE-787.
**Reachability:** any `SEQUENCE OF` / `SET OF` decode — certificate extensions,
CRL entries, CTL entries, PKCS#7 `signerInfos`. Practical only with large DER
input (hundreds of MB) such as a crafted CMS envelope or signed installer.

```c
// decode.c:637  accumulation, no overflow check
DWORD bytesNeeded = arrayDesc->minArraySize, cItems = 0, capacity = 0, decoded;
...
// decode.c:714
bytesNeeded += size;                                    // size from per-item decoder
...
// decode.c:752  multiply, wraps on 32-bit
nextData = (BYTE *)rgItems + cItems * arrayDesc->itemSize;
// decode.c:759-766  write loop assumes full (unwrapped) size
*(BYTE **)((BYTE *)rgItems + i * arrayDesc->itemSize + arrayDesc->pointerOffset) = nextData;
ret = arrayDesc->decodeFunc(ptr, itemSizes[i].encodedLen, ...,
                            (BYTE *)rgItems + i * arrayDesc->itemSize, ...);
```

`bytesNeeded` (`DWORD`) is summed across many items with no saturation, and
`cItems * arrayDesc->itemSize` is a 32-bit multiply. If either wraps,
`CRYPT_DecodeEnsureSpace` allocates the wrapped (small) size while the write
loop proceeds to populate the real (large) item count → heap overflow. Lower
severity than 2.2 because of the very large input required and because 64-bit
builds do not wrap the multiply. Fix with overflow-checked add/multiply helpers.

Note: the analogous accumulation in `CRYPT_AsnDecodeSequence`
(`decode.c:528-534`, `bytesNeeded += items[i].size - items[i].minSize`) shares
the same unchecked-`DWORD` pattern and should be hardened at the same time.

---

### 2.4 [MEDIUM, 32-bit] DWrite sbix integer overflow bypasses bounds check

**File:** `dlls/dwrite/opentype.c:3122-3134`
**CWE:** CWE-190 → CWE-125.
**Reachability:** glyph-image-format probing whenever a font face carrying an
`sbix` table is loaded — colour/emoji rendering through DirectWrite, font
enumeration on install. Fonts arrive via Install, document embedding,
`AddFontMemResourceEx`, or DirectWrite custom file loaders.

```c
num_strikes = table_read_be_dword(&table, FIELD_OFFSET(struct sbix_header, num_strikes));
sbix_header  = table_read_ensure(&table, 0,
        FIELD_OFFSET(struct sbix_header, strike_offset[num_strikes]));   // (overflow)
if (sbix_header)
{
    for (i = 0; i < num_strikes; ++i)
    {
        unsigned int strike_offset = GET_BE_DWORD(sbix_header->strike_offset[i]); // (OOB)
        ...
    }
}
```

The bounds helper itself is correct:

```c
// opentype.c:1307
static const void *table_read_ensure(const struct dwrite_fonttable *table,
                                     unsigned int offset, unsigned int size)
{
    if (size > table->size || offset > table->size - size)
        return NULL;
    return table->data + offset;
}
```

…but the *size argument* is computed by
`FIELD_OFFSET(struct sbix_header, strike_offset[num_strikes])`, which expands to
`base_offset + num_strikes * sizeof(uint32_t)`. `num_strikes` is a 32-bit field
read from the font. On a 32-bit Wine process, `num_strikes >= 0x40000000` makes
`num_strikes * 4` wrap, so the computed size is small, `table_read_ensure`
returns a valid pointer, and the loop then reads `strike_offset[i]` for
`num_strikes` iterations far past the table mapping → large OOB read (info
disclosure or crash). 64-bit builds do not wrap the multiply, so the bounds
check holds there.

Fix: clamp `num_strikes` to `(table.size - base_offset) / sizeof(uint32_t)`
before forming the `FIELD_OFFSET` subscript, or use an overflow-checked size
computation.

---

### 2.5 [LOW] `WINEPRELOADRESERVE` is honoured without provenance check

**File:** `loader/preloader.c:1419-1438` (and `loader/preloader_mac.c:709-720`)
**CWE:** CWE-20.
**Reachability:** same-user only — the preloader is not SUID on modern distros,
so this is **not** a privilege boundary crossing.

```c
static const char res[] = "WINEPRELOADRESERVE=";
if (!wld_strncmp( *p, res, sizeof(res)-1 )) reserve = *p + sizeof(res) - 1;
...
if (reserve) preload_reserve( reserve );
```

`WINEPRELOADRESERVE` is parsed from the environment and `preload_reserve()`
hex-parses it and `mmap(MAP_FIXED)`s the requested range (overlap checks exist,
but there is no origin validation). For a local attacker this is a useful
address-space-shaping primitive to pair with a separate memory-corruption bug,
plus a cheap self-DoS by reserving commonly-used fixed addresses. Documented as
low because it grants no new privilege on its own.

---

## 3. Unsuccessful paths (verified false positives / non-issues)

Recorded so they are not re-investigated. Each was flagged by a sub-agent and
then rejected after reading the code.

### wineserver (`server/`)

- **`get_req_data_after_objattr` / object-attribute overflow
  (`request.c:210`).** Claimed integer overflow in
  `sizeof(*attr) + sd_len + name_len`. **False:** the validating caller
  `get_req_object_attributes` (`request.c:183-184`) uses subtraction-based
  comparisons (`size - sizeof(*attr) < attr->sd_len`, etc.) and caps
  `name_len < 65534` (`:194`). No wrap, no OOB.
- **`filter_token` integer overflow (`token.c:1360-1362`).** **False:** the
  `min(req->privileges_size, get_req_data_size())` construction bounds
  `priv_count`, and `get_sid_count` re-validates the remaining size. No
  underflow.
- **`filter_token` access bypass (`token.c:1369`).** Claimed unrestricted
  token duplication. **False / by design:** the caller already had to open the
  source with `TOKEN_DUPLICATE` (`token.c:1353`); `alloc_handle_no_access_check`
  reuses the source handle's existing access, matching Windows
  `DuplicateToken` semantics.
- **`map_image_view` namelen underflow (`mapping.c:1788`).** **False:** the
  `get_req_data_size() < sizeof(*image)` guard precedes the subtraction.
- **`sock` send-length / debugger exception-param copies.** **False:** both
  validate `req->len` against `get_req_data_size()` and the structural maximum
  before use.

### Loader

- **PT_INTERP NULL/`l_interp` deref (`preloader.c:1472`).** Reachable with a
  malformed `argv[1]`, but the preloader is not SUID — self-DoS only, no
  privilege gain. Noted, not escalated.
- **`e_phoff` stack overrun (`preloader.c:937`).** The check at `:959-964`
  (`e_phnum` against `loadcmds[16]`, then `e_phoff + maplength > sizeof(buf)`)
  catches the overrun. Not exploitable as described.
- **`set_process_name` argv shift (`preloader.c:1386`).** Requires a
  non-standard, non-contiguous argv layout that the kernel does not produce.
  Not realistically reachable.
- **`realpath`/`dlopen` TOCTOU in `main.c`.** Requires the attacker to already
  control a directory in Wine's install path; not a Wine-specific weakness.

### Network / RPC

- **RPC NDR `FC_CVARRAY` offset overflow (`rpcrt4/ndr_marshall.c:2200`).**
  Claimed `memcpy(*ppMemory + offset, ..., bufsize)` without bound. **False:**
  `ReadVariance` (`:502-508`) enforces `ActualCount <= MaxValue` **and**
  `ActualCount + Offset <= MaxValue`, which mathematically guarantees
  `offset + esize*ActualCount <= esize*MaxValue = memsize` for any `esize >= 1`.
  The copy stays inside the `NdrAllocateZero(memsize)` allocation.
- **WinHTTP chunked-encoding `content_length` overflow
  (`winhttp/request.c`).** Accumulation exists but the worst case is an
  oversized declared length, not a short-buffer write; no memory-safety
  consequence demonstrated. Left as a robustness note, not a finding.
- **WinINet FTP PASV `sscanf`, `lstrcpyW` URL build, cookie domain nesting.**
  Inspected; bounds are computed before the copies and the parsers cap input.
  No demonstrable corruption — downgraded to "did not confirm".

### File formats

- **TIFF IFD count overflow (`windowscodecs/metadatahandler.c:1422`).**
  **False:** `count` is `USHORT`; `count * sizeof(entry)` (~12 B) tops out near
  786 KB and cannot wrap a 32-bit size.
- **DWrite COLR base-glyph walk (`opentype.c:3036`).** **False:**
  `table_read_ensure` validates `offset + size <= table->size` and
  `num_baseglyph_records` is `u16`; no overflow.
- **DWrite NAME record indexing (`opentype.c:2387`, `:2395`).** **False:** the
  dispatcher (`:2463-2464`) calls
  `table_read_ensure(..., count * sizeof(struct name_record))` before any
  `records[i]` access, and `string_offset + offset` is `u16 + u16` widened to
  `unsigned int` — no wrap, no OOB.
- **DWrite GSUB/GPOS `feature_index[i]` (`opentype.c:2830`).** **False:** the
  iteration bound is the same `count` that was range-checked by the enclosing
  `table_read_ensure`.
- **`localfontfilestream_ReadFileFragment` off-by-one (`font.c:5485`).**
  **False:** `offset >= stream->size - 1` correctly rejects
  `offset == stream->size - 1`. A narrow `stream->size == 0` edge case would
  require the loader to accept a zero-byte font, which it does not.
- **crypt32 UTF-8 name decode (`decode.c:1805`).** The `cchWideChar` argument is
  in bytes rather than wchars, but `MultiByteToWideChar` is deterministic on the
  same input, so the conversion cannot exceed the size computed by the earlier
  sizing call (`:1747`); the trailing NUL fits. No OOB write.

---

## 4. Priority recommendations

1. **Fix the ASN.1 length off-by-one (2.2) first.** It is the most broadly
   reachable (every certificate/CMS path) and the fix is two lines in one
   primitive.
2. **Harden EMF record handlers (2.1).** Add the record-relative bounds helper
   and overflow-checked allocations across the Poly\*16 / blit handlers. This is
   the most directly weaponisable bug class (controlled heap write on 32-bit).
3. **Replace unchecked `DWORD` size arithmetic in `crypt32/decode.c`
   (2.3)** with overflow-checked helpers (`CRYPT_AsnDecodeArray` and
   `CRYPT_AsnDecodeSequence`).
4. **Clamp `num_strikes` in the sbix path (2.4)** before the `FIELD_OFFSET`
   subscript.

---

## 5. Scope notes / not yet examined

No code changes were made on this branch — this document is the only artefact.
The following surfaces were *not* covered and are reasonable next targets:

- Font parsing inside `dlls/win32u/freetype.c` outside the FreeType calls
  (style matching, `GetFontData` fallbacks).
- `dlls/dwrite/opentype.c` CFF DICT/INDEX and GSUB/GPOS extension subtables
  (only spot-checked).
- MSI/CAB parsing (`dlls/msi`, `dlls/cabinet`).
- crypt32 `msg.c` / `chain.c` (CMS message and chain building) in depth.
- wineserver `registry.c` and `mapping.c` beyond the handlers reviewed.
- The recent `vbscript` parser changes visible in the branch history.
- Build tooling (`tools/widl`, `tools/winebuild`, `winegcc`).
