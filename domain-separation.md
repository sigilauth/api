# Sigil Auth — Domain Separation in Signatures

**License:** Apache-2.0  
**Status:** Normative specification  
**Date:** 2026-04-26  
**Audit:** Security review 2026-04-26

---

## Why

Domain separation and action-context binding prevent two classes of attacks:

### 1. Cross-Protocol Confusion

Without operation-specific domain tags, a signature produced for one protocol flow can be replayed in another.

**Attack prevented:**
- Attacker crafts identical byte payloads for auth and MPA flows
- Without domain tags, signature from one flow verifies in the other
- With domain tags, each flow hashes different input → signature fails cross-flow verification

### 2. Action-Context Substitution

Without cryptographic binding of action_context, a compromised server can swap the displayed action after the user approves.

**Attack prevented (auth flow):**
- Server sends challenge with action: "View dashboard"
- User approves on device
- Compromised server substitutes action: "Delete all data" in its records
- Without binding: server proceeds with destructive action (user approved challenge bytes, not action)
- With binding: device signature commits to `SHA256(action_context)` — substitution detectable

See security audit 2026-04-26 for full exploit analysis.

---

## Normative Tags

### Signing Operations

All signing operations in Sigil Auth **MUST** prepend a domain tag to the message before hashing.

| Operation | Tag (UTF-8 bytes including trailing NUL) | Byte length |
|-----------|------------------------------------------|-------------|
| Authentication challenge/response | `SIGIL-AUTH-V1\x00` | 14 bytes |
| Multi-party authorisation approval | `SIGIL-MPA-V1\x00` | 13 bytes |
| Secure decrypt envelope | `SIGIL-DECRYPT-V1\x00` | 18 bytes |
| Conversation envelope signature | `SIGIL-CONV-V1\x00` | 14 bytes |

### Key Derivation Functions

KDF operations use domain tags as salts or context separators.

| Operation | Tag (UTF-8 bytes with padding) | Byte length | Purpose |
|-----------|-------------------------------|-------------|---------|
| Session pictogram Argon2id KDF | `SIGIL-PAIR-V1\x00\x00\x00` | 16 bytes | Salt for pair handshake pictogram derivation (zero-padded to meet Argon2id 16-byte salt requirement) |

**String representation in code:**

```go
const (
    DomainAuth    = "SIGIL-AUTH-V1\x00"
    DomainMPA     = "SIGIL-MPA-V1\x00"
    DomainDecrypt = "SIGIL-DECRYPT-V1\x00"
    DomainConv    = "SIGIL-CONV-V1\x00"
    DomainPair    = "SIGIL-PAIR-V1\x00\x00\x00"  // KDF salt, zero-padded to 16 bytes
)
```

The `\x00` is a literal NUL byte (0x00), not the two-character sequence backslash-x-zero-zero.

---

## Algorithm

For both signing and verification:

```
tagged := domain_tag || message
hash := SHA256(tagged)
signature := ECDSA-P256-Sign(private_key, hash)
```

Where `||` is byte concatenation.

**Critical requirement:** The verifier **MUST** use the same tag the signer used. A signature produced under `SIGIL-AUTH-V1\x00` **MUST NOT** verify under `SIGIL-MPA-V1\x00`.

**Implementation note:** Implementations append the tag as raw bytes before the message bytes, then hash the concatenated result. Example in pseudocode:

```python
def sign_with_domain(private_key, message_bytes, domain_tag):
    tagged = domain_tag.encode('utf-8') + message_bytes
    hash = sha256(tagged)
    return ecdsa_sign(private_key, hash)
```

---

## Per-Flow Signing Inputs

| Flow | Tag | Message bytes (after tag) | Total signed input |
|------|-----|---------------------------|-------------------|
| Auth — server signs challenge | `SIGIL-AUTH-V1\x00` | challenge_bytes \|\| SHA256(canonical_json(action_context)) | tag \|\| challenge_bytes \|\| action_hash |
| Auth — device signs response | `SIGIL-AUTH-V1\x00` | challenge_bytes \|\| SHA256(canonical_json(action_context)) | tag \|\| challenge_bytes \|\| action_hash |
| MPA — device signs approval | `SIGIL-MPA-V1\x00` | actionContextJSON (canonical) | tag \|\| actionContextJSON |
| MPA — server verifies approval | `SIGIL-MPA-V1\x00` | actionContextJSON (canonical) | tag \|\| actionContextJSON |
| Decrypt — server signs envelope | `SIGIL-DECRYPT-V1\x00` | decrypt_id \|\| ciphertext | tag \|\| decrypt_id \|\| ciphertext |
| Conversation — client/server sign envelope payload | `SIGIL-CONV-V1\x00` | canonical_json(payload) | tag \|\| canonical_json(payload) |

**Notes:**
- Auth flow: `challenge_bytes` is 32 random bytes, `action_hash` is 32-byte SHA256 of canonical action_context JSON (total 64 bytes after tag)
- MPA flow: signs the raw action context JSON bytes directly (already commits to action)
- Decrypt flow: signs the envelope (decrypt_id + ciphertext bytes)
- Conversation flow: signs the canonical JSON payload before ECIES encryption (wire-protocol.md §5)

---

## Canonical JSON (RFC 8785)

All action_context JSON **MUST** be canonicalized per **RFC 8785** (JSON Canonicalization Scheme) before hashing or signing.

**Canonicalization rules:**
1. **No whitespace** — strip all spaces, tabs, newlines outside string values
2. **Object keys sorted** — ASCII lexicographic order (byte-by-byte comparison)
3. **Minimal numeric encoding:**
   - Integers: no leading zeros, no exponent notation (e.g., `123` not `1.23e2`)
   - Floats: IEEE 754 double precision, shortest decimal representation
4. **String escaping:** minimal — only control characters U+0000 to U+001F escaped as `\uXXXX`
5. **UTF-8 encoding** — all text as UTF-8 bytes

**Empty action_context:** When no action context is provided, the canonical form is the empty JSON object `{}` (two bytes: `0x7b 0x7d`).

**Example canonicalization:**

```javascript
// Input (with whitespace)
{
  "description": "Sign in to Engine Management",
  "type": "engine_login",
  "user_id": "alice"
}

// Canonical output (RFC 8785)
{"description":"Sign in to Engine Management","type":"engine_login","user_id":"alice"}
```

**SHA256 of empty action_context:**

```
SHA256("{}") = 44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a
```

This fixed value **MUST** be used when integrator passes no action_context to challenge creation.

**Implementation libraries:**
- JavaScript: `canonicalize` (npm)
- Python: `canonicaljson` (PyPI)
- Go: `github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer`
- Swift: Manual implementation per RFC 8785 rules
- Kotlin: Manual implementation per RFC 8785 rules

---

## Versioning

The `-V1` suffix permits future migration to new signature schemes or additional context.

**Current requirement:** Implementations **MUST** accept only `-V1` tags until a successor specification is published. No tag fallback is permitted — a signature with an unrecognised tag **MUST** be rejected.

**Future migrations:** When `-V2` is introduced, both versions may coexist during a migration window. Implementations will verify using the tag version indicated by the protocol message.

---

## Test Vectors

See `api/test-vectors/domain-separation/` for canonical test vectors covering each tag + message combination, with expected signature R||S bytes for known keypairs.

All test vectors use **RFC 6979 deterministic ECDSA** so signatures are reproducible across implementations.

**Available vectors:**
- `auth-v1.json` — Authentication challenge/response with domain tag
- `mpa-v1.json` — Multi-party authorisation approval with domain tag
- `decrypt-v1.json` — Secure decrypt envelope with domain tag
- `conv-v1.json` — Conversation envelope signature with domain tag
- `pair-v1.json` — Session pictogram Argon2id KDF with domain-separated salt (see also `api/test-vectors/wire-protocol/session-pictogram.json`)

---

## Migration

This is a **breaking wire change**. All clients and servers **MUST** upgrade simultaneously.

**Sigil Auth v0.1.0** is the first release with this requirement. Pre-v0.1.0 deployments do not exist in production, so no migration path is defined.

**Future deployments:** If rolling upgrades are required, the migration strategy will be documented in a separate specification.

---

## Compliance

Implementations in the following components **MUST** implement domain separation per this specification:

- Server (Go) — `server/internal/crypto/ecdsa.go`
- CLI device (Go) — `cli-device/internal/crypto/ecdsa.go`
- iOS app (Swift) — CryptoKit signing operations
- Android app (Kotlin) — Keystore signing operations
- macOS desktop (Swift) — Secure Enclave / YubiKey signing
- Windows desktop (C#) — TPM / Windows Hello signing
- Linux desktop (Go/Rust) — TPM / YubiKey signing

All implementations **MUST** pass the canonical test vectors in `api/test-vectors/domain-separation/`.

---

## References

- **BIP-62** — Low-S signature normalisation (prevents malleability)
- **RFC 6979** — Deterministic ECDSA signature generation
- **FIPS 186-4** — Digital Signature Standard (ECDSA on P-256)
- **Security audit 2026-04-26** — Cross-protocol confusion vulnerability analysis
