# Sigil Auth — Pictogram Wordlist

**License:** Apache-2.0  
**Status:** Normative specification  
**Date:** 2026-04-26

---

## Purpose

The pictogram wordlist is the canonical mapping from 6-bit indices (0-63) to human-speakable words used for verbal device verification during pairing.

**Security property:** The wordlist is a trust anchor for man-in-the-middle (MITM) detection. Device and server must derive identical speakable strings from the same fingerprint. Wordlist drift between implementations causes false MITM positives and breaks pairing.

---

## Canonical 64-Word List

All Sigil Auth implementations **MUST** use this exact wordlist in this exact order. Reordering or substitution is a protocol-breaking change.

| Index | Word | Category |
|-------|------|----------|
| 0  | apple      | Fruits |
| 1  | banana     | Fruits |
| 2  | grapes     | Fruits |
| 3  | orange     | Fruits |
| 4  | lemon      | Fruits |
| 5  | cherry     | Fruits |
| 6  | strawberry | Fruits |
| 7  | kiwi       | Fruits |
| 8  | carrot     | Vegetables |
| 9  | corn       | Vegetables |
| 10 | broccoli   | Vegetables |
| 11 | mushroom   | Vegetables |
| 12 | pepper     | Vegetables |
| 13 | avocado    | Vegetables |
| 14 | onion      | Vegetables |
| 15 | peanut     | Vegetables |
| 16 | pizza      | Food |
| 17 | burger     | Food |
| 18 | taco       | Food |
| 19 | donut      | Food |
| 20 | cookie     | Food |
| 21 | cake       | Food |
| 22 | cupcake    | Food |
| 23 | popcorn    | Food |
| 24 | car        | Transport |
| 25 | taxi       | Transport |
| 26 | bus        | Transport |
| 27 | rocket     | Transport |
| 28 | plane      | Transport |
| 29 | helicopter | Transport |
| 30 | sailboat   | Transport |
| 31 | bicycle    | Transport |
| 32 | dog        | Animals |
| 33 | cat        | Animals |
| 34 | fish       | Animals |
| 35 | butterfly  | Animals |
| 36 | bee        | Animals |
| 37 | fox        | Animals |
| 38 | lion       | Animals |
| 39 | elephant   | Animals |
| 40 | tree       | Nature |
| 41 | sunflower  | Nature |
| 42 | cactus     | Nature |
| 43 | clover     | Nature |
| 44 | blossom    | Nature |
| 45 | rainbow    | Nature |
| 46 | star       | Nature |
| 47 | moon       | Nature |
| 48 | house      | Places |
| 49 | mountain   | Places |
| 50 | peak       | Places |
| 51 | volcano    | Places |
| 52 | island     | Places |
| 53 | moai       | Places |
| 54 | tent       | Places |
| 55 | castle     | Places |
| 56 | key        | Objects |
| 57 | bell       | Objects |
| 58 | books      | Objects |
| 59 | guitar     | Objects |
| 60 | anchor     | Objects |
| 61 | crown      | Objects |
| 62 | diamond    | Objects |
| 63 | fire       | Objects |

---

## Design Rationale

### Structure

**8 categories × 8 words = 64 total** (clean power-of-2 for 6-bit indexing)

Categories provide cognitive grouping for memorability and reduce confusion when verbalizing:
- **Fruits** (0-7)
- **Vegetables** (8-15)
- **Food** (16-23)
- **Transport** (24-31)
- **Animals** (32-39)
- **Nature** (40-47)
- **Places** (48-55)
- **Objects** (56-63)

### Word Selection Criteria

1. **Short (1-2 syllables preferred):** Easier to pronounce, faster to verify
2. **Globally recognizable:** Common concepts across cultures
3. **Unambiguous:** No homophones or easily confused words (e.g., "pear" vs "pair", "won" vs "one")
4. **Family-friendly:** No offensive, violent, or inappropriate terms
5. **Phonetically distinct:** Minimal overlap in pronunciation across categories
6. **ASCII-representable:** All words are common English words with standard ASCII spelling

### Emoji Correlation

Each word corresponds to an emoji character for visual display (per protocol-spec §3.6), but **the speakable word is canonical, not the emoji**. Emoji rendering is platform-specific and display-only. The text wordlist is the source of truth for verification.

Emoji-to-word mapping is documented in `working/protocol-spec.md` §3.6 and visually in platform UIs, but implementations **MUST** derive speakable strings from this wordlist, not from emoji names.

---

## Algorithm

Pictogram derivation per protocol-spec §3.6:

```
fingerprint = SHA256(device_public_key)  // 32 bytes

// Interpret first 4 bytes as big-endian uint32
bits = (fingerprint[0] << 24) | (fingerprint[1] << 16) | 
       (fingerprint[2] << 8)  | fingerprint[3]

// Extract 5 × 6-bit indices from first 30 bits
indices = [
  (bits >> 26) & 0x3F,  // bits 0-5   (most significant)
  (bits >> 20) & 0x3F,  // bits 6-11
  (bits >> 14) & 0x3F,  // bits 12-17
  (bits >> 8)  & 0x3F,  // bits 18-23
  (bits >> 2)  & 0x3F,  // bits 24-29 (least significant used)
]

// Map each index to word from canonical wordlist
pictogram = [WORDLIST[idx] for idx in indices]

// Speakable format (space-separated per DECISIONS.md D8/D10)
speakable = " ".join(pictogram)
```

**Example:**

```
fingerprint = a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2
first_4_bytes = a1b2c3d4 (hex) = 2712879060 (decimal)
indices = [40, 27, 11, 3, 53]
pictogram = ["tree", "rocket", "mushroom", "orange", "moai"]
speakable = "tree rocket mushroom orange moai"
```

---

## Speakable Format (DECISIONS.md D8/D10)

### JSON Payloads

Space-separated string in `pictogram_speakable` field:

```json
{
  "pictogram": ["tree", "rocket", "mushroom", "orange", "moai"],
  "pictogram_speakable": "tree rocket mushroom orange moai"
}
```

### URL Query Parameters

Hyphen-separated for URL-safe transmission:

```
?pictogram=tree-rocket-mushroom-orange-moai
```

**Implementation note:** Platforms may provide both `.speakable` (space-separated) and `.urlSafeForm` (hyphen-separated) accessors, but the canonical storage format is space-separated per D10.

---

## Stability Guarantee

**This wordlist is immutable.** Reordering, renaming, or substituting any word is a **protocol-breaking change** that will cause:
- MITM false positives during pairing
- Fingerprint verification failures
- Cross-implementation incompatibility

Future protocol versions may introduce a **new** wordlist with a version indicator, but v1 clients and servers will continue using this exact wordlist indefinitely.

---

## Test Vectors

Canonical test vectors are at `api/test-vectors/pictogram.json`. All implementations **MUST** pass these vectors to ensure byte-for-byte wordlist alignment.

**Sample test vectors:**

| Fingerprint (hex, first 4 bytes) | Indices | Expected Words |
|----------------------------------|---------|----------------|
| `00000000...` | [0, 0, 0, 0, 0] | `["apple", "apple", "apple", "apple", "apple"]` |
| `a1b2c3d4...` | [40, 27, 11, 3, 53] | `["tree", "rocket", "mushroom", "orange", "moai"]` |
| `ffffffff...` | [63, 63, 63, 63, 63] | `["fire", "fire", "fire", "fire", "fire"]` |

---

## Compliance

All Sigil Auth implementations **MUST** use this wordlist:

- ✅ Server (Go) — `server/pkg/pictogram/wordlist.go`
- ✅ Push Relay (Go) — `relay/internal/pictogram/pictogram.go`
- ❌ CLI Device (Go) — **BROKEN** — uses animal-themed wordlist, must be updated
- ✅ macOS Desktop (Swift) — `desktop/macos/Sources/SigilAuth/Crypto/Pictogram.swift`
- ✅ Linux Desktop (Rust) — `desktop/linux/crates/sigil-wire/src/pictogram.rs`
- 🔲 Windows Desktop (C#) — not yet implemented
- 🔲 iOS App (Swift) — not yet implemented
- 🔲 Android App (Kotlin) — not yet implemented

**Migration:** CLI Device is the only implementation requiring wordlist replacement. All others already comply.

---

## References

- **Protocol Spec §3.6** — Emoji Pictogram Derivation algorithm
- **DECISIONS.md D8** — Pictogram speakable format (spaces, not hyphens)
- **DECISIONS.md D10** — JSON field naming (`pictogram_speakable`)
- **Test Vectors** — `api/test-vectors/pictogram.json`
- **Emoji List** — `working/protocol-spec.md` §3.6 (display-only, not canonical for verification)
