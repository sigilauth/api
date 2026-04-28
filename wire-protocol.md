# Sigil Auth — Wire Protocol (SIGIL-CONV-V1)

**License:** Apache-2.0  
**Status:** Normative specification  
**Version:** 1.0.0  
**Date:** 2026-04-26

---

## 1. Why — Transport-Independent Security

### 1.1 Design Goal

The SIGIL-CONV-V1 wire protocol provides **conversation-level mutual asymmetric security** independent of the transport layer. Every request and response between client and server uses cryptographic sign-then-encrypt envelopes.

**Core principle:** The protocol WILL run under HTTPS in production, but we design and implement it LIKE it's running under HTTP. The protocol COULD run under HTTP and still be secure.

### 1.2 Threat Model

We defend against an **active on-path attacker** with full control over the network:

| Threat | Defense |
|--------|---------|
| **Passive observation** | ECIES encryption of all payloads (confidentiality) |
| **Active MITM during pair** | Pictogram-based out-of-band verification (mandatory user confirmation) |
| **Message tampering** | ECDSA signatures on all messages (integrity) |
| **Replay attacks** | Timestamp windows + nonce tracking (freshness) |
| **Cross-server replay** | Audience binding (server pubkey hash in signatures) |
| **Impersonation** | Mutual authentication (client and server both sign) |
| **Compromised CAs** | No reliance on TLS certificate chains for authentication |
| **Corporate MITM proxies** | No reliance on TLS for confidentiality or integrity |

**TLS is defense-in-depth only.** All confidentiality, integrity, authentication, and replay protection comes from the protocol layer.

### 1.3 Deployment Context

**Production deployments SHOULD use HTTPS** for:
- HTTP/2 performance benefits
- Browser ecosystem compatibility
- DPI evasion in hostile networks
- Defense against protocol-level weaknesses we haven't found yet

**Operators MAY deploy over plain HTTP** without compromising security properties. The protocol's threat model assumes the transport is hostile.

**Conformance testing MUST run over plain HTTP** to verify transport-independent security.

---

## 2. Cryptographic Primitives

All primitives match existing Sigil specifications. No new algorithms introduced.

### 2.1 Algorithm Suite

| Purpose | Algorithm | Parameters |
|---------|-----------|------------|
| Digital signature | ECDSA | P-256 (secp256r1), SHA-256 |
| Encryption | ECIES | P-256 ECDH + HKDF-SHA256 + AES-256-GCM |
| Key derivation | HKDF | SHA-256, context-specific info strings |
| Hashing | SHA-256 | For signatures, fingerprints, domain separation |
| Random generation | CSPRNG | Platform-native secure random |

### 2.2 ECDSA Signature Format

**Wire format:** Fixed 64-byte R||S encoding (big-endian, zero-padded)

**Normalization:** BIP-62 low-S requirement (if S > order/2, signature MUST be rejected)

**Domain separation:** All signatures use domain tags per `api/domain-separation.md`

### 2.3 ECIES Encryption

**Algorithm:** Standard ECIES with P-256 ECDH

**Key derivation:**
```
ephemeral_keypair = ECDH.generate()
shared_secret = ECDH(ephemeral_private, recipient_static_public)
derived_key = HKDF-SHA256(shared_secret, salt=fingerprint, info="SIGIL-CONV-V1-AES256")
aes_key = derived_key[0:32]
```

**Encryption:**
```
nonce = CSPRNG(12)  // 96-bit nonce
ciphertext, tag = AES-256-GCM.encrypt(aes_key, nonce, plaintext, aad=ephemeral_public)
envelope = ephemeral_public || nonce || ciphertext || tag
```

**CRITICAL:** Ephemeral keypair MUST be generated fresh for each encryption using platform CSPRNG. Ephemeral key reuse breaks IND-CCA2 security and leaks plaintext information.

**Wire format:**
```
ephemeral_public_key (33 bytes, compressed P-256)
|| nonce (12 bytes)
|| ciphertext (variable)
|| tag (16 bytes)
```

**Total overhead:** 61 bytes + ciphertext length

---

## 3. Identity Model

Every actor has a **static P-256 keypair** serving as their cryptographic identity.

### 3.1 Server Identity

```
Server Static Keypair (P-256)
├── Private key: HSM-protected (production) or encrypted at rest (development)
└── Public key: Sent to client during pair handshake
```

**Server identity is deployment-scoped.** Each deployment (staging, production, customer-hosted) has its own server identity keypair.

**Server pubkey fingerprint:**
```
server_fingerprint = SHA256(server_public_key_compressed)
```

### 3.2 Client Identity

```
Device Static Keypair (P-256)
├── Private key: Hardware-bound (Secure Enclave, StrongBox, TPM, YubiKey)
└── Public key: Sent to server during pair handshake
```

**Device pubkey fingerprint:**
```
device_fingerprint = SHA256(device_public_key_compressed)
```

**Hardware binding:** Private keys are generated in hardware security modules and NEVER leave the chip. User presence (biometric or PIN) gates every signing operation.

### 3.3 Key Lifetime

**Static keys are long-lived.** v1 uses static keypairs only. No ephemeral session keys.

**Forward secrecy:** Deferred to v2 (Noise IK with ephemeral DH). Acceptable threat model for v1 because:
- Static keys are hardware-backed and non-extractable
- Compromise requires physical device access + user presence bypass
- No session transcripts stored long-term server-side

---

## 4. Pair Handshake

Initial pairing establishes mutual trust between client and server using a **session-only pictogram** with time-bound verification.

### 4.1 Handshake Initiation

**Client → Server (plaintext over TLS or HTTP):**

```json
GET /pair/init?client_pub=base64(33 bytes compressed P-256)
```

**Server response (plaintext):**

```json
200 OK
{
  "server_id": "sigil-prod-001",
  "server_public_key": "base64(33 bytes, compressed P-256)",
  "server_nonce": "base64(32 bytes)",
  "expires_at": "2026-04-26T10:00:10Z",
  "session_pictogram": ["apple", "rocket", "fox", "anchor", "moon", "house"],
  "session_pictogram_speakable": "apple rocket fox anchor moon house"
}
```

**Server-side state (in-memory, configurable TTL):**

```json
{
  "server_nonce": "hex(32 bytes)",
  "client_public_key": "base64(33 bytes)",
  "status": "pending",
  "issued_at": "Unix seconds",
  "expires_at": "Unix seconds"
}
```

**Server nonce properties:**
- Cryptographically random (32 bytes from CSPRNG)
- Single-use (consumed ONLY on successful pair completion, not on failed attempts)
- **10-second absolute TTL for cryptographic handshake** (non-negotiable security bound)
- Configurable pending-approval TTL (default 5 minutes, range 30s to 7 days) — applies AFTER handshake completes
- Discarded after expiry or consumption

**Two-phase timing model:**
1. **Phase 1 — Cryptographic handshake (10s max):**
   - Client requests `/pair/init`
   - Server generates nonce, derives pictogram
   - Both sides compute pictogram
   - Pictogram committed to server's pending state
   - **Attacker grinding window = 10s (fixed)**

2. **Phase 2 — Admin approval (configurable TTL):**
   - Pictogram already locked into server state from Phase 1
   - Admin receives pictogram via OOB channel (Slack, email, ticket, etc.)
   - Admin takes minutes/hours/days to verify and approve
   - **No additional grinding capacity** — pictogram unchangeable after Phase 1

**Pending-approval TTL guidance:**
- **30s–1min:** Live admin clicks approve immediately
- **5min–1hour:** Slack/IM bot, phone TTS
- **1hour–24hours:** Email magic-link
- **1day–7days:** Support ticket workflow

**Rate limiting (REQUIRED to prevent multi-session amplification):**
- Max pending handshakes per source IP: 3 concurrent
- Max `/pair/init` rate per source IP: 10 requests/minute
- Server SHOULD log and alert when rate limits triggered

Without rate limits, attacker floods server with 10⁶ concurrent pending sessions, achieving ~1% collision probability across the set. Rate limiting enforces per-handshake bound.

**Security note:** Both pubkeys and nonce are sent in plaintext. MITM detection happens via session pictogram OOB verification (§4.3). The 10-second handshake window bounds attacker grinding capacity; 6-entry pictogram (46-bit entropy) provides cryptographic security under this bound.

### 4.2 Session Pictogram Derivation

**Algorithm (both client and server compute identically):**

```
inputs:
  server_pub:    33 bytes (compressed SEC1 P-256 public key)
  client_pub:    33 bytes (compressed SEC1 P-256 public key)
  server_nonce:  32 bytes (cryptographic random, fresh per handshake)

// Step 1: Hash inputs
password = SHA-256(server_pub || client_pub || server_nonce)  // 32 bytes

// Step 2: Argon2id key derivation
salt     = "SIGIL-PAIR-V1\x00\x00\x00"  // 16 bytes, domain-separated, zero-padded
derived  = Argon2id(
             password = password,
             salt     = salt,
             m        = 65536,    // 64 MiB memory
             t        = 10,       // 10 iterations
             p        = 1,        // single-threaded
             dkLen    = 32        // 32-byte output
           )

// Step 3: Extract 6 indices from derived key
// Each index is 16 bits, modulo 192 (pool size)
indices = []
for i in 0..5:
    word_index = (derived[2*i] << 8) | derived[2*i+1]
    indices[i] = word_index % 192

// Step 4: Map to emoji-word pairs
session_pictogram = [PICTOGRAM_POOL[i] for i in indices]
```

**Entropy:** 6 × log₂(192) ≈ 46 bits

**Work factor:** Argon2id(m=64 MiB, t=10) ≈ 3 seconds per derivation on attacker GPU (assumes adversarial hardware optimized for Argon2id; ~128,000 derivations/second on 1000-GPU farm)

**Collision resistance during 10-second handshake window:**
- 1000-GPU farm grinding capacity: ~1,280,000 attempts in 10s
- 2^46 / 1,280,000 ≈ 1 in 55 million collision probability per handshake
- Cryptographically infeasible

**CRITICAL CLARIFICATION:** The 10-second window is the **cryptographic handshake bound** (server nonce generation → pictogram commitment to server state), NOT the admin approval window. Admin can take hours or days to approve via async OOB channels, but the pictogram is locked into server state within 10s. Attacker grinding capacity is bounded by the handshake window, not the approval latency.

**Domain separation:** Salt uses `SIGIL-PAIR-V1` domain tag per `api/domain-separation.md` pattern (zero-padded to 16 bytes for Argon2id salt requirement).

### 4.3 Out-of-Band Verification (MANDATORY)

**Workflow — assisted pair (with live admin):**

1. User opens device app, enters server URL
2. Device sends `GET /pair/init` with `client_pub`
3. Server responds with `handshake_init` (server_pub + server_nonce + expires_at)
4. Both sides compute `session_pictogram` from (server_pub, client_pub, server_nonce)
5. **Device displays:** "Session pictogram: 🍎 🚀 🦊 ⚓ 🌙 🏠 (expires in 8s)"
6. **Server admin UI displays:** "Pending pair from Sarah's iPhone: 🍎 🚀 🦊 ⚓ 🌙 🏠 (expires in 8s)"
7. User reads pictogram aloud to admin (voice, in-person, Slack, phone — any OOB channel)
8. Admin verifies pictogram on server UI matches what user reported
9. Admin clicks "Approve" in server UI
10. Server marks nonce consumed, issues pair completion to device
11. Device persists `(server_pub, server_url)` to local state

**If admin doesn't approve before TTL expiry:**
- Handshake expires server-side
- Device retries with fresh `GET /pair/init` (new nonce)
- User re-reads new pictogram to admin
- No replay risk (old nonce is discarded)

**Client UI requirements:**
- Display pictogram in large, emoji + text format
- Show countdown timer ("expires in Xs")
- Auto-refresh if handshake expires (prompt user to retry)
- Treat pictogram mismatch as MITM attack (reject and alert)

**Why session pictogram?** Attacker cannot pre-compute collisions — server_nonce is fresh per handshake and expires in 10 seconds. Argon2id work factor + 46-bit entropy + 10s window + rate limiting make real-time grinding cryptographically infeasible.

### 4.3.1 Async OOB Channel Patterns

**Operator deployment menu** — choose OOB approval channel based on operational needs:

| Channel | Latency | Approval Mechanism | Implementation Notes |
|---------|---------|-------------------|---------------------|
| **Live admin (in-person/phone/voice)** | seconds | Server admin UI button | Admin sees pending pair request with pictogram, clicks "Approve". Tightest UX, simplest deployment. |
| **Slack/IM bot DM** | seconds–minutes | Bot DM with [Approve]/[Deny] buttons | Bot calls server's `/pair/approve` API when admin clicks button. Bot shows pictogram in DM for admin verification. |
| **Email magic-link** | minutes–hours | Unique per-handshake URL signed by server | Email contains pictogram + signed approval URL. Admin clicks URL to approve. Server validates URL signature before marking approved. |
| **Support ticket workflow** | hours–days | Manual ticket review, agent triggers approval | User creates ticket with pictogram. Support agent reviews, verifies legitimacy, manually triggers approval via admin panel. |
| **Phone TTS callback (legacy/accessibility)** | seconds–minutes | DTMF press-1 to approve | Bot calls admin phone number, reads pictogram aloud via TTS, waits for DTMF input. Accessible for vision-impaired admins. |

**Common pattern:** Server displays pictogram on pending pair request. OOB channel transports pictogram to admin. Admin verifies pictogram matches what user reported via separate channel. Admin triggers approval action.

**Critical security requirements (operator scope, not wire protocol):**

1. **Admin approval endpoint MUST be authenticated** to prevent unauthorized approval. Example attack without auth:
   - Attacker captures server_nonce from pending pair request
   - Attacker calls `POST /pair/approve?nonce=<captured_nonce>` directly
   - Pair succeeds without admin actually approving
   - **Mitigation:** Approval endpoint requires admin authentication (Bearer token, mTLS, etc.)

2. **Admin UI MUST NOT batch-approve pending pairs.** Each pair request requires explicit pictogram comparison even when many pending. Example attack with batch approval:
   - Attacker floods server with 1000 pending pair requests
   - Admin sees "1000 pending pairs" and clicks "Approve All"
   - Attacker's MITM pair gets approved without pictogram verification
   - **Mitigation:** UI forces per-pair approval with pictogram displayed for each

Both requirements are out of scope for SIGIL-CONV-V1 wire protocol but critical for secure deployment.

### 4.4 Unassisted Pair (Self-Service)

For consumer self-service deployments without live admin:

**Pre-shared server pubkey distribution:**
- App-store-baked default (hardcoded in app for official server)
- Signed website QR code poster
- DNSSEC TXT record at `_sigil-pubkey.<server-domain>`

**Workflow:**
1. Device receives `server_pub` during handshake
2. Device compares `server_pub` against pre-shared pubkey
3. If match: pair automatically approved (no admin intervention)
4. If mismatch: reject with "Server identity does not match expected — possible MITM"

**Session pictogram still displayed** for UX confidence, but cryptographic anchor is the pubkey match (not the pictogram).

**Primary path:** Assisted pair (§4.3) with live admin verification. Unassisted pair is fallback for self-service deployments.

###4.5 Pair Completion

**Client → Server (after admin approval, or pubkey match for unassisted):**

```json
POST /pair/complete
{
  "server_nonce": "base64(32 bytes)",
  "client_public_key": "base64(33 bytes)",
  "device_info": {
    "name": "Sarah's iPhone",
    "platform": "ios",
    "os_version": "18.0"
  }
}
```

**CRITICAL (SIG-2026-RAVEN-4):** `device_info.name` is client-controlled and displayed in admin UI. Admin UI MUST sanitize before display:
- Escape HTML entities (prevent XSS: `<script>stealToken()</script>`)
- Strip control characters (prevent terminal injection: `\x1b[2J`)
- Strip CSV injection payloads (prevent `=cmd|'/C calc'!A0`)
- Truncate to 64 characters maximum
- Replace non-printable ASCII with `�`

Unsanitized display creates admin-targeted injection attacks. Wire protocol cannot enforce UI behavior, but spec mandates requirement for secure deployment.

**Server verification:**
1. Lookup `server_nonce` in pending handshakes
2. Verify nonce not expired (`now - issued_at <= configured_ttl`)
3. Verify nonce not consumed
4. Verify `client_public_key` matches what was in `/pair/init`
5. Verify admin has approved (or auto-approve for unassisted pair with pre-shared pubkey match)
6. **Mark nonce consumed ONLY after all verifications pass**
7. Return success

**CRITICAL (SIG-2026-RAVEN-1):** Nonce MUST only be consumed on successful completion. Failed requests (invalid client_pub, unapproved, expired) leave nonce unconsumed. This prevents DoS where attacker races legitimate client with garbage requests to consume nonces. Rate limiting provides defense-in-depth against brute-force on unconsumed nonces.

**Server response:**

```json
200 OK
{
  "status": "paired",
  "server_public_key": "base64(33 bytes)",
  "paired_at": "2026-04-26T10:00:09Z"
}
```

**Expiry handling:**

If nonce expired or already consumed:

```json
410 Gone
{
  "error": "handshake_expired",
  "message": "Pair handshake expired or already used. Retry /pair/init."
}
```

### 4.6 Post-Pair State

After successful pair:

**Client stores:**
- `server_public_key`
- `server_url`
- `paired_at` timestamp

**Server does NOT store client pubkey** (Sigil is stateless). Client pubkey is sent with every subsequent request envelope (§5).

**Trust is unidirectional from client to server.** Server has no persistent state. Client decides which server pubkeys to trust.
---

## 5. Conversation Envelope

After pairing, **every request and response** uses sign-then-encrypt envelopes.

**Plaintext endpoints (SIG-2026-RAVEN-14):** Only pair handshake endpoints use plaintext JSON over TLS. All post-pair communication uses envelopes.

| Endpoint | Transport | Rationale |
|----------|-----------|-----------|
| `GET /pair/init` | Plaintext JSON | No shared key yet — session pictogram provides MITM detection |
| `POST /pair/complete` | Plaintext JSON | No shared key yet — nonce verification prevents replay |
| `POST /envelope` | Sign-then-encrypt envelope | Post-pair — mutual signatures + ECIES encryption |
| All other endpoints | Sign-then-encrypt envelope | Post-pair — confidentiality and integrity required |

**Security note:** Plaintext pair endpoints are safe because session pictogram (§4.2) provides MITM detection via out-of-band verification. Once pairing completes, all subsequent traffic uses envelopes with mutual authentication and encryption.

### 5.1 Request Envelope

**Plaintext payload structure:**

```json
{
  "action": "challenge.create",
  "body": {
    // Action-specific fields (see §7)
  },
  "timestamp": 1714122000,
  "nonce": "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",
  "audience": "e3b0c44298fc1c149afbf4c8996fb924..."
}
```

**Field definitions:**

| Field | Type | Description |
|-------|------|-------------|
| `action` | string | Action type (§7) |
| `body` | object | Action-specific parameters |
| `timestamp` | int64 | Unix seconds (UTC) |
| `nonce` | string | 16 random bytes (hex-encoded, 32 chars) |
| `audience` | string | SHA256(server_public_key_compressed) in hex |

**Canonical JSON:** Payload MUST be serialized per RFC 8785 (sorted keys, no whitespace) before signing.

**Sign-then-encrypt process:**

```
// 1. Canonicalize payload
canonical_json = RFC8785_canonicalize(payload)

// 2. Sign with domain tag
domain_tag = "SIGIL-CONV-V1\x00"  // 14 bytes including NUL
signed_bytes = domain_tag || canonical_json
signature_hash = SHA256(signed_bytes)
r, s = ECDSA_sign(client_private_key, signature_hash)

// BIP-62: Normalize to low-S (SIG-2026-FINDING-5)
if s > curve_order / 2:
  s = curve_order - s
client_signature = r || s  // 64 bytes R||S

// 3. Build inner envelope
inner_envelope = {
  "client_public_key": base64(client_public_key_compressed),  // 33 bytes
  "payload": canonical_json,
  "signature": base64(client_signature)  // 64 bytes
}
inner_json = RFC8785_canonicalize(inner_envelope)

// 4. Encrypt to server
outer_ciphertext = ECIES_encrypt(server_public_key, inner_json)

// 5. Send as base64
POST /envelope
Content-Type: application/json
{
  "envelope": base64(outer_ciphertext)
}
```

**Wire format of outer ciphertext:**
```
ephemeral_public (33) || nonce (12) || ciphertext (variable) || tag (16)
```

### 5.2 Server Envelope Verification

```
// 1. Decrypt outer envelope
inner_json = ECIES_decrypt(server_private_key, outer_ciphertext)
inner_envelope = JSON.parse(inner_json)

// 2. Extract client pubkey and signature
client_public_key = base64_decode(inner_envelope.client_public_key)
client_signature = base64_decode(inner_envelope.signature)
payload_json = inner_envelope.payload  // already canonical from client

// 3. Derive client fingerprint
client_fingerprint = SHA256(client_public_key)

// 4. Verify signature with domain tag
r = client_signature[0:32]
s = client_signature[32:64]

// BIP-62: Reject high-S signatures (SIG-2026-FINDING-5)
if s > curve_order / 2:
  return error("MALFORMED_SIGNATURE")

domain_tag = "SIGIL-CONV-V1\x00"
signed_bytes = domain_tag || payload_json
signature_hash = SHA256(signed_bytes)
if not ECDSA_verify(client_public_key, signature_hash, r, s):
  return error("INVALID_SIGNATURE")

// 5. Parse payload
payload = JSON.parse(payload_json)

// 6. Verify replay protection (§6)
if abs(now() - payload.timestamp) > 300:
  return error("TIMESTAMP_EXPIRED")
if nonce_seen(payload.nonce):
  return error("NONCE_REUSED")
if payload.audience != SHA256(server_public_key):
  return error("AUDIENCE_MISMATCH")

// 7. Record nonce (5-min TTL)
nonce_store.add(payload.nonce, ttl=300)

// 8. Process action
handle_action(payload.action, payload.body, client_fingerprint)
```

**Error response timing (SIG-2026-RAVEN-15):**

To prevent timing side-channels distinguishing decryption failure from signature failure:

1. **Catch all envelope errors:** Decryption failure, malformed JSON, invalid signature, replay checks — all SHOULD return same generic error to client.

2. **Constant-time response:** Server SHOULD return `ENVELOPE_INVALID` (HTTP 400) without leaking which verification step failed.

3. **Detailed logging server-side:** Log specific failure reason (decrypt vs sig-verify vs replay) server-side for debugging, but do NOT expose to client.

**Implementation guidance:**

```
try:
  inner_json = ECIES_decrypt(...)
  envelope = parse_and_verify(inner_json)  // all verification steps
  process_action(envelope.payload)
catch (DecryptError, SignatureError, ReplayError) as e:
  log_server_side(e)  // detailed reason for ops/debugging
  return HTTP 400 { "error": "ENVELOPE_INVALID" }  // generic to client
```

**Why:** Distinguishing decryption failure from signature failure leaks information about ciphertext validity. Attacker crafting malformed envelopes learns nothing about which step failed, preventing oracle attacks.

### 5.3 Response Envelope

Server responses use the same sign-then-encrypt pattern:

```json
{
  "status": "ok",
  "body": {
    // Action-specific response
  },
  "timestamp": 1714122005,
  "nonce": "f0e1d2c3b4a59687f1e2d3c4b5a69708"
}
```

**No `audience` field in responses** — responses are encrypted to the client pubkey extracted from the request envelope.

**Server signing:**

```
// 1. Canonicalize response
canonical_json = RFC8785_canonicalize(response)

// 2. Sign with domain tag
domain_tag = "SIGIL-CONV-V1\x00"
signed_bytes = domain_tag || canonical_json
signature_hash = SHA256(signed_bytes)
server_signature = ECDSA_sign(server_private_key, signature_hash)

// 3. Build inner envelope
inner_envelope = {
  "server_public_key": base64(server_public_key_compressed),
  "payload": canonical_json,
  "signature": base64(server_signature)
}
inner_json = RFC8785_canonicalize(inner_envelope)

// 4. Encrypt to client
outer_ciphertext = ECIES_encrypt(client_public_key, inner_json)

// 5. Send as base64
{
  "envelope": base64(outer_ciphertext)
}
```

### 5.4 Client Response Verification

Same process as server verification (§5.2), but client verifies:
- Server signature against known `server_public_key`
- Timestamp freshness (300s window)
- Nonce uniqueness (client MUST maintain nonce store with 300s retention)
- No audience check (responses don't bind audience)

**CRITICAL:** Client MUST track response nonces to prevent replay attacks. Attacker capturing a response within the 300s window can replay it if client doesn't maintain a nonce store. (SIG-2026-FINDING-2)

### 5.5 Push Relay Delivery (SIG-2026-RAVEN-12)

**Purpose:** Push relay routes server-originated envelopes to offline devices via APNs/FCM.

**Trust model:** Relay is **semi-trusted** — knows device_fingerprint → push_token mapping, but MUST NOT read envelope contents.

**Relay responsibilities:**

1. **Receive envelopes from server:**
   ```
   POST https://relay.sigilauth.com/push
   
   {
     "server_id": "string",
     "fingerprint": "hex(sha256)",
     "payload": { ... },
     "timestamp": "unix_seconds",
     "request_signature": "base64(64 bytes ECDSA P-256)"
   }
   ```
   
   **Request signature:** Server signs push request using ECDSA P-256 with signature payload:
   ```
   SIGIL-RELAY-PUSH-V1\x00{server_id}\x00{fingerprint}\x00{timestamp}
   ```
   
   **Context:** `SIGIL-RELAY-PUSH-V1` provides domain separation from other signature flows (pair, envelope, MPA). Relay verifies signature using server's registered public key to prevent push request forgery.

2. **Opacity requirement (CRITICAL):**
   - Relay MUST treat envelope as opaque ciphertext
   - Relay CANNOT decrypt (envelope encrypted to device public key, relay has no decryption key)
   - Relay MUST NOT log envelope contents (GDPR/privacy — envelope may contain PII)

3. **Signature verification (OPTIONAL):**
   - Relay MAY verify server signature for spam filtering
   - Requires relay to know server public key
   - If verification fails, relay MAY reject (prevents relay abuse)
   - If relay skips verification, treats envelope as opaque blob (pure routing)

4. **Routing:**
   - Lookup device_fingerprint → push_token in relay database
   - If not found, return 404 to server
   - If found, deliver envelope via APNs (iOS) or FCM (Android)

5. **Delivery semantics:**
   - Relay sends envelope as data payload in push notification
   - Device receives push, extracts envelope, decrypts locally
   - Relay does NOT retry on delivery failure (server's responsibility to retry)

**Wire format (relay → device via APNs/FCM):**

```json
{
  "aps": {
    "content-available": 1,
    "alert": {
      "title": "Sigil Auth",
      "body": "New authentication request"
    }
  },
  "envelope": "base64(outer_ciphertext)"
}
```

**Security properties:**

| Property | Holds? | Mechanism |
|----------|--------|-----------|
| Relay cannot read envelope | YES | ECIES encrypted to device pubkey (relay has no decryption key) |
| Relay can verify server signature | YES (optional) | If relay knows server pubkey, can verify outer signature |
| Relay cannot forge envelopes | YES | Requires server private key to sign |
| Replay protection | YES | Device verifies timestamp + nonce per §6 |

**Implementation note:** Relay opacity is critical. Even if relay operator is trusted, compromise of relay database should NOT expose envelope contents. Envelope confidentiality depends only on device private key security (Secure Enclave / StrongBox).

---

## 6. Replay Protection

### 6.1 Timestamp Window

All requests and responses include `timestamp` field (Unix seconds, UTC).

**Acceptance window:** 300 seconds (5 minutes)

**Verification:**
```
if abs(current_time - message.timestamp) > 300:
  reject("TIMESTAMP_EXPIRED")
```

**Clock skew tolerance:** 300-second window accommodates reasonable clock drift. Integrators with stricter requirements MAY reduce to 60 seconds, but MUST document the requirement.

### 6.2 Nonce Tracking

All requests and responses include `nonce` field (16 random bytes, hex-encoded).

**Server-side nonce store:**
- Type: LRU cache or Bloom filter
- Retention: 300 seconds (matches timestamp window)
- Key: nonce hex string (32 chars)
- Value: timestamp of first observation

**Verification:**
```
if nonce_store.contains(nonce):
  reject("NONCE_REUSED")
nonce_store.add(nonce, ttl=300)
```

**Implementation notes:**
- Bloom filters acceptable for low-collision use cases (0.1% false positive rate)
- Redis `SET nonce EX 300 NX` provides atomic check-and-set
- In-memory maps require TTL eviction (sweep every 60s)

### 6.3 Audience Binding

Client requests include `audience` field = `SHA256(server_public_key_compressed)` in hex.

**Purpose:** Prevents cross-server replay. Attacker cannot replay a request envelope intended for Server A to Server B.

**Server verification:**
```
expected_audience = SHA256(server_public_key)
if payload.audience != expected_audience:
  reject("AUDIENCE_MISMATCH")
```

**Server responses do NOT include audience** — responses are encrypted to the specific client pubkey from the request, providing implicit binding.

---

## 7. Action Types

All envelope requests specify an `action` field identifying the operation.

### 7.1 Enrollment Actions

| Action | Direction | Description |
|--------|-----------|-------------|
| `enrollment.request` | Client → Server | Request enrollment (device awaits admin approval) |
| `enrollment.status` | Client → Server | Poll enrollment status |
| `enrollment.approved` | Server → Client | Admin approved enrollment (push notification) |

### 7.2 Authentication Actions

| Action | Direction | Description |
|--------|-----------|-------------|
| `challenge.create` | Integrator → Server | Create authentication challenge |
| `challenge.notify` | Server → Client | Deliver challenge (push or WebSocket) |
| `challenge.respond` | Client → Server | Submit signed challenge response |

### 7.3 Multi-Party Authorization (MPA)

| Action | Direction | Description |
|--------|-----------|-------------|
| `mpa.request` | Integrator → Server | Request M-of-N approval |
| `mpa.notify` | Server → Client | Deliver MPA approval request |
| `mpa.respond` | Client → Server | Submit approval or rejection |
| `mpa.status` | Integrator → Server | Poll MPA completion status |

### 7.4 Secure Decrypt

| Action | Direction | Description |
|--------|-----------|-------------|
| `decrypt.request` | Integrator → Server | Request device decrypt payload |
| `decrypt.notify` | Server → Client | Deliver encrypted payload for decryption |
| `decrypt.respond` | Client → Server | Submit decrypted result |
| `decrypt.status` | Integrator → Server | Retrieve decrypted payload |

---

## 8. Pending-Approval State Machine

Enrollment flow requires out-of-band admin approval.

### 8.1 Client Enrollment Request

**Client → Server (envelope):**

```json
{
  "action": "enrollment.request",
  "body": {
    "user_identifier": "sarah@example.com",
    "device_info": {
      "name": "Sarah's iPhone",
      "platform": "ios",
      "model": "iPhone 15 Pro",
      "os_version": "18.0"
    },
    "attestation": {
      "platform": "ios",
      "attestation_object": "base64(...)",
      "client_data_hash": "base64(...)"
    }
  },
  "timestamp": 1714122000,
  "nonce": "...",
  "audience": "..."
}
```

**Server response (envelope):**

```json
{
  "status": "pending",
  "body": {
    "enrollment_id": "550e8400-e29b-41d4-a716-446655440000",
    "device_fingerprint": "a1b2c3d4...",
    "device_pictogram": ["apple", "banana", "plane", "car", "dog", "fish"],
    "device_pictogram_speakable": "apple banana plane car dog fish",
    "message": "Awaiting admin approval. Share your pictogram with your administrator.",
    "poll_interval": 30
  },
  "timestamp": 1714122001,
  "nonce": "..."
}
```

**Pictogram clarification:** Enrollment uses **device pictogram** (static, derived from `SHA256(device_public_key)` using 64-entry wordlist per `api/pictogram-wordlist.md`). This is distinct from **session pictogram** (§4, derived from Argon2id KDF with server_nonce using 192-entry pool). Device pictogram is a stable identifier for the device public key; session pictogram is an ephemeral MITM detector for pair handshakes. Both serve different trust anchors.

### 8.2 Server Pending State

**Server stores (in-memory or database):**

```json
{
  "enrollment_id": "uuid",
  "device_fingerprint": "hex(64)",
  "client_public_key": "base64(33)",
  "user_identifier": "string",
  "device_info": {...},
  "status": "pending",
  "created_at": "ISO8601",
  "expires_at": "ISO8601"  // 24 hours from creation
}
```

**Pending enrollment TTL:** 24 hours. After expiry, client must re-request enrollment.

**Rate limiting (REQUIRED to prevent memory exhaustion):**
- Max `enrollment.request` actions per client fingerprint: 10 requests/minute
- Max pending enrollments server-wide: 100 concurrent
- Server SHOULD log and alert when rate limits triggered

Without rate limiting, attacker floods server with enrollment requests, each creating 24-hour pending state. Rate limiting prevents memory exhaustion.

### 8.3 Admin Approval (Out-of-Band)

**Admin flow:**
1. User contacts admin (email, Slack, phone): "My pictogram is apple banana plane car dog fish — please approve"
2. Admin logs into integrator's admin panel
3. Admin sees pending enrollment with pictogram
4. Admin verifies pictogram matches what user reported
5. Admin clicks "Approve"

**Integrator's admin panel calls:**

```
POST /admin/enrollments/{enrollment_id}/approve
Authorization: Bearer {admin_token}
```

**Scope note (SIG-2026-RAVEN-16):** This endpoint is **integrator-scope, not wire protocol**. The `/admin/` namespace is the integrator's application API for administrative operations. Wire protocol defines device↔server envelope flows (§5), not admin UI backend APIs. Integrator implementations MAY use different auth schemes (OAuth, session cookies, API keys) and endpoint paths for admin operations.

**Server actions on approval:**
1. Update enrollment status to `approved`
2. Notify client via push (envelope to device fingerprint)

### 8.4 Approval Notification (Push)

**Server → Client (envelope via push relay):**

```json
{
  "action": "enrollment.approved",
  "body": {
    "enrollment_id": "550e8400-e29b-41d4-a716-446655440000",
    "approved_at": "2026-04-26T10:05:00Z",
    "approved_by": "admin@example.com"
  },
  "timestamp": 1714122300,
  "nonce": "..."
}
```

**Client response:** None required. Client updates local state to `enrolled`.

### 8.5 Enrollment Status Polling (Optional)

If push notification fails, client MAY poll:

**Client → Server (envelope):**

```json
{
  "action": "enrollment.status",
  "body": {
    "enrollment_id": "550e8400-e29b-41d4-a716-446655440000"
  },
  "timestamp": 1714122060,
  "nonce": "...",
  "audience": "..."
}
```

**Server response:**

```json
{
  "status": "ok",
  "body": {
    "enrollment_status": "approved" | "pending" | "rejected" | "expired",
    "approved_at": "ISO8601",  // if approved
    "approved_by": "string"    // if approved
  },
  "timestamp": 1714122061,
  "nonce": "..."
}
```

---

## 9. Test Vectors

Test vectors are at `api/test-vectors/wire-protocol/`.

### 9.1 Vector Structure

```
api/test-vectors/wire-protocol/
├── pair-handshake.json          # Plaintext pair exchange
├── envelope-request.json        # Full sign-then-encrypt request
├── envelope-response.json       # Full sign-then-encrypt response
├── enrollment-flow.json         # Complete enrollment state machine
└── replay-attacks.json          # Invalid timestamp/nonce/audience cases
```

### 9.2 Worked Example — Session Pictogram Over HTTP

**Scenario:** Client pairs with server over plain `http://` (no TLS) using session pictogram with 10-second handshake window.

**Step 1: Handshake initiation (t=0s)**

```
GET http://sigil.example.com/pair/init?client_pub=AwEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMQ==
```

**Step 2: Server response (t=0s)**

```
200 OK
Content-Type: application/json

{
  "server_id": "test-server",
  "server_public_key": "AgEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMg==",
  "server_nonce": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY=",
  "expires_at": "2026-04-26T10:00:10Z",
  "session_pictogram": ["apple", "rocket", "fox", "anchor", "moon", "house"],
  "session_pictogram_speakable": "apple rocket fox anchor moon house"
}
```

**Step 3: Both sides compute session pictogram (t=1s)**

```
password = SHA-256(server_pub || client_pub || server_nonce)
derived = Argon2id(password, salt="SIGIL-PAIR-V1\x00\x00\x00", m=65536, t=10, p=1, dkLen=32)
indices = [(derived[0]<<8|derived[1])%192, ..., (derived[10]<<8|derived[11])%192]
session_pictogram = [POOL[i] for i in indices]
// Result: ["apple", "rocket", "fox", "anchor", "moon", "house"]
```

**Step 4: User verifies OOB (t=3s)**

User reads "apple rocket fox anchor moon house" to admin over phone. Admin sees same pictogram on server UI. Admin clicks "Approve".

**Step 5: Pair completion (t=5s)**

```
POST http://sigil.example.com/pair/complete
Content-Type: application/json

{
  "server_nonce": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXphYmNkZWY=",
  "client_public_key": "AwEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMQ==",
  "device_info": {"name": "Test Device", "platform": "cli"}
}
```

```
200 OK
Content-Type: application/json

{
  "status": "paired",
  "server_public_key": "AgEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMg==",
  "paired_at": "2026-04-26T10:00:05Z"
}
```

**Security analysis (over plain HTTP with active MITM):**

| Property | Holds? | Evidence |
|----------|--------|----------|
| Confidentiality of pubkeys/nonce | NO | Sent in plaintext — acceptable (nonce is single-use, pubkeys are public) |
| MITM detection | YES | User verifies session pictogram OOB within handshake window |
| Pre-computation attack | BLOCKED | Attacker cannot pre-compute — server_nonce is fresh per handshake |
| Real-time grinding | BLOCKED | 1000-GPU farm: ~1.28M attempts in 10s vs 2^46 = 1 in 55M collision probability |
| Nonce replay | BLOCKED | Server marks nonce consumed after successful completion only |
| Rate limiting bypass | BLOCKED | Max 3 concurrent + 10/min per IP prevents multi-session amplification |
| Server impersonation | BLOCKED | MITM cannot compute matching pictogram in 10s window |

**Conclusion:** Session pictogram over HTTP is cryptographically secure under 10-second handshake bound with rate limiting. MITM attack is computationally infeasible.

### 9.3 Test Obligations

**Conformance tests MUST include (SIG-2026-RAVEN-5):**

1. **Session pictogram derivation:**
   - Known `(server_pub, client_pub, server_nonce)` → expected Argon2id output
   - Expected 6 indices (modulo 192)
   - Expected emoji-word labels from canonical pool
   - Test vectors at `api/test-vectors/wire-protocol/session-pictogram.json`

2. **Pair handshake over plain HTTP:**
   - `GET /pair/init` → server response with `server_nonce`
   - Both sides compute session pictogram
   - `POST /pair/complete` → success
   - Verify TLS-independent security

3. **Handshake timing and nonce behavior:**
   - 10-second handshake window enforcement
   - Nonce expiry after configured TTL
   - Nonce consumed only on successful completion (not on failure)
   - Failed attempts leave nonce unconsumed

4. **Rate limiting:**
   - Max 3 concurrent pending handshakes per IP
   - Max 10 `/pair/init` requests per minute per IP
   - Verify rate limit errors (429 Too Many Requests)

5. **Configurable TTL enforcement:**
   - Minimum 30 seconds (reject shorter)
   - Maximum 7 days (reject longer)
   - Default 5 minutes if not specified

6. **Envelope request/response over plain HTTP:**
   - Verify confidentiality and integrity
   - Sign-then-encrypt construction

7. **Replay attack tests:**
   - Stale timestamp (>300s)
   - Reused nonce
   - Wrong audience
   - Reused server_nonce

8. **Signature verification:**
   - Invalid signatures
   - BIP-62 high-S rejection

All test vectors use **RFC 6979 deterministic ECDSA** for reproducibility. Argon2id test vectors use fixed parameters (m=65536, t=10, p=1). Session pictogram pool defined in `api/session-pictogram-pool.md` (192 emoji-word pairs, curated by Iris+Suki).

### 9.4 Worked Example — Enrollment Over HTTP

**Scenario:** Device requests enrollment. Server responds pending. Admin approves OOB. Server sends approval envelope. All over plain HTTP.

**Prerequisites:**
- Device has keypair: `client_priv`, `client_pub`
- Server has keypair: `server_priv`, `server_pub`
- Pair handshake already completed (device knows `server_pub`)

---

**Step 1: Client sends enrollment request (t=0s)**

Client constructs envelope (§5.1):

```
payload = {
  "action": "enrollment.request",
  "body": {
    "user_identifier": "alice@example.com",
    "device_info": {"name": "Alice's iPhone", "platform": "ios"}
  },
  "timestamp": 1714122000,
  "nonce": "cli-nonce-001",
  "audience": "sigil.example.com"
}

canonical_json = RFC8785(payload)
signed_bytes = "SIGIL-CONV-V1\x00" || canonical_json
signature = ECDSA_sign(client_priv, SHA256(signed_bytes))

inner_envelope = {
  "client_public_key": base64(client_pub),
  "payload": canonical_json,
  "signature": base64(signature)
}
inner_json = RFC8785(inner_envelope)
outer_ciphertext = ECIES_encrypt(server_pub, inner_json)
```

HTTP request:

```
POST http://sigil.example.com/envelope
Content-Type: application/json

{
  "envelope": "<base64 ciphertext: ephemeral_pub || nonce || ct || tag>"
}
```

---

**Step 2: Server responds pending (t=1s)**

Server decrypts, verifies signature (§5.2), computes device_pictogram:

```
device_fingerprint = SHA256(client_pub)
// Static pictogram from 64-entry wordlist
device_pictogram = derive_pictogram(device_fingerprint)  // ["apple", "banana", ...]
```

Server constructs response envelope:

```
response_payload = {
  "status": "pending",
  "body": {
    "enrollment_id": "550e8400-e29b-41d4-a716-446655440000",
    "device_fingerprint": hex(device_fingerprint),
    "device_pictogram": device_pictogram,
    "device_pictogram_speakable": "apple banana plane car dog fish",
    "message": "Awaiting admin approval. Share pictogram with admin.",
    "poll_interval": 30
  },
  "timestamp": 1714122001,
  "nonce": "srv-nonce-resp-001"
}

canonical_json = RFC8785(response_payload)
signed_bytes = "SIGIL-CONV-V1\x00" || canonical_json
signature = ECDSA_sign(server_priv, SHA256(signed_bytes))

inner_envelope = {
  "client_public_key": base64(server_pub),  // server signs, so "client" = server
  "payload": canonical_json,
  "signature": base64(signature)
}
inner_json = RFC8785(inner_envelope)
outer_ciphertext = ECIES_encrypt(client_pub, inner_json)
```

HTTP response:

```
200 OK
Content-Type: application/json

{
  "envelope": "<base64 ciphertext>"
}
```

Client decrypts, verifies server signature, sees "pending" status.

---

**Step 3: Admin approval (t=300s, out-of-band)**

User contacts admin (Slack, email, phone): "My device pictogram is apple banana plane car dog fish — please approve enrollment."

Admin sees pending enrollment in admin panel with same pictogram. Admin clicks "Approve". Server updates enrollment status to `approved`.

---

**Step 4: Server sends approval notification (t=305s)**

Server constructs approval envelope:

```
approval_payload = {
  "action": "enrollment.approved",
  "body": {
    "enrollment_id": "550e8400-e29b-41d4-a716-446655440000",
    "approved_at": "2026-04-26T10:05:05Z",
    "approved_by": "admin@example.com"
  },
  "timestamp": 1714122305,
  "nonce": "srv-nonce-approval-001"
}

<sign and encrypt per §5.1>
```

Server sends to push relay targeting `device_fingerprint`. Relay delivers via APNs/FCM. Device receives, decrypts, verifies signature, updates local state to `enrolled`.

---

**Security analysis (over plain HTTP):**

| Property | Holds? | Evidence |
|----------|--------|----------|
| Request confidentiality | YES | ECIES encryption (ephemeral key per message) |
| Response confidentiality | YES | ECIES encryption |
| Request integrity | YES | ECDSA signature verified by server |
| Response integrity | YES | ECDSA signature verified by client |
| Replay attack prevention | YES | Timestamp + nonce checked per §6 |
| MITM substitution | BLOCKED | Device pictogram verified OOB by user+admin |
| Server impersonation | BLOCKED | Client verifies server signature against paired `server_pub` |

**Conclusion:** Enrollment over plain HTTP is secure with sign-then-encrypt envelopes + OOB pictogram verification.

---

## 10. Migration from Current Protocol

### 10.1 Breaking Change

This is a **protocol-breaking change**. Current Sigil deployments use:
- Plaintext JSON challenges over TLS (per DECISIONS.md D2)
- ECIES encryption only for sensitive payloads (MPA, decrypt)

SIGIL-CONV-V1 wraps **every request and response** in sign-then-encrypt envelopes.

### 10.2 Migration Strategy

**Pre-v1.0 deployments:** None exist in production. First production release will ship with SIGIL-CONV-V1.

**Future migrations:** If v2 is introduced, both protocols MAY coexist during a migration window. Servers will negotiate protocol version via `/info` endpoint:

```json
GET /info
{
  "server_id": "...",
  "protocol_versions": ["SIGIL-CONV-V1", "SIGIL-CONV-V2"],
  "preferred_version": "SIGIL-CONV-V2"
}
```

Clients choose highest mutually-supported version.

**Downgrade attack mitigation (SIG-2026-FINDING-4):** `/info` endpoint is unauthenticated (plaintext before envelope exchange). Active MITM can strip higher versions from response, forcing downgrade.

**Defense:** Clients SHOULD cache the highest-known-supported protocol version from previous successful handshakes. If cached version is missing from `/info` response, client SHOULD alert user to potential downgrade attack before proceeding.

### 10.3 Backward Compatibility

**v1 has no backward compatibility requirements.** This is the first normative wire protocol specification.

---

## 11. Forward Secrecy — Future Work

### 11.1 v1 Static Keys Only

SIGIL-CONV-V1 uses **static keypairs only**. No ephemeral session keys. No forward secrecy.

**Rationale:**
- Static keys are hardware-backed and non-extractable
- Compromise requires physical device access + biometric bypass (very high bar)
- Server is stateless — no long-term transcript storage
- Acceptable threat model for MVP

**Risk:** If client or server private key is compromised (e.g., hardware extraction attack), past encrypted messages can be decrypted retroactively.

### 11.2 v2 Ephemeral DH (Noise IK)

Future v2 will add **ephemeral Diffie-Hellman** per session for forward secrecy.

**Candidate protocol:** Noise IK pattern
- Static-to-static authentication (existing keypairs)
- Ephemeral-ephemeral key exchange per session
- Forward secrecy: compromise of static keys does not decrypt past sessions

**Migration plan:** v2 introduced as opt-in. v1 continues indefinitely for devices without ephemeral key support.

---

## 12. Security Properties Summary

| Property | Mechanism |
|----------|-----------|
| **Confidentiality** | ECIES encryption of all payloads |
| **Integrity** | ECDSA signatures on all messages |
| **Authentication (client → server)** | Client signs requests with hardware-backed private key |
| **Authentication (server → client)** | Server signs responses with server private key |
| **MITM detection** | Pictogram OOB verification during pair |
| **Replay protection** | Timestamp window (300s) + nonce tracking |
| **Cross-server replay protection** | Audience binding (server pubkey hash in requests) |
| **Transport independence** | All properties hold over plain HTTP |
| **Forward secrecy** | NOT PROVIDED in v1 (deferred to v2) |

---

## 13. Implementation Compliance

All Sigil implementations MUST implement this protocol:

| Component | Status |
|-----------|--------|
| Server (Go) | PENDING |
| CLI Device (Go) | PENDING |
| iOS App (Swift) | PENDING |
| Android App (Kotlin) | PENDING |
| macOS Desktop (Swift) | PENDING |
| Windows Desktop (C#) | PENDING |
| Linux Desktop (Rust/Go) | PENDING |

**Conformance requirement:** All implementations MUST pass test vectors in `api/test-vectors/wire-protocol/`.

---

## 14. References

### 14.1 Normative References

- **RFC 8785** — JSON Canonicalization Scheme (JCS)
- **RFC 6979** — Deterministic ECDSA signature generation
- **BIP-62** — Low-S signature normalization (malleability prevention)
- **FIPS 186-4** — Digital Signature Standard (ECDSA on P-256)
- **NIST SP 800-56A** — ECDH key agreement
- **NIST SP 800-108** — HKDF key derivation

### 14.2 Cross-References

- `api/domain-separation.md` — Signature domain tags (CONV-V1, PAIR-V1 added per SIG-2026-RAVEN-7)
- `api/pictogram-wordlist.md` — Canonical 64-entry wordlist for **enrollment device pictograms** (static, derived from device fingerprint per §8.1)
- `api/session-pictogram-pool.md` — Canonical 192-entry pool for **session pictograms** (ephemeral, Argon2id-derived per §4.2) — **coordination item: curation by Iris+Suki**
- `api/test-vectors/wire-protocol/` — Normative test vectors
- `working/DECISIONS.md` — D2 (plaintext challenges superseded by this spec)

### 14.3 Implementation Libraries

**ECIES:**
- Go: `github.com/ecies/go/v2`
- Swift: `CryptoKit` + manual ECIES (Apple does not provide ECIES, requires custom impl)
- Kotlin: `org.bouncycastle.crypto.engines.IESEngine`
- Rust: `ecies-ed25519` or `ecies` crate

**Canonical JSON (RFC 8785):**
- JavaScript: `canonicalize` (npm)
- Python: `canonicaljson` (PyPI)
- Go: `github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer`

---

## 15. Integrator API (Out-of-Scope for SIGIL-CONV-V1)

**SIG-2026-RAVEN-13:** Integrator-to-server communication is a distinct trust boundary from device-to-server and is **not subject to SIGIL-CONV-V1 envelope requirements**.

**Trust boundary comparison:**

| Aspect | Device↔Server | Integrator↔Server |
|--------|---------------|-------------------|
| Network | Public internet, hostile | Local/firewalled/IP-whitelisted |
| Trust anchor | Hardware-backed device key | Server-side credentials |
| Threat model | Active MITM, untrusted CAs | Network-isolated, controlled |
| Auth method | ECIES envelopes, mutual sigs | mTLS or API key |

**Recommended deployment:**

- Integrator API SHOULD run on separate server/port from public device-facing endpoints
- Network isolation: local network, VPN, or IP allowlist
- **Preferred auth:** mTLS with server operating as CA, issuing client certs to integrators
- **Fallback auth:** Bearer token / API key (acceptable under network isolation)

**Current webhook delivery** (`internal/webhook` HMAC-SHA256 signing) is acceptable under this trust model. Future spec MAY define richer integrator authentication, but envelope-style ECIES is not required for server↔server traffic on isolated networks.

**Webhook integrity:** HMAC-SHA256 with shared secret per integrator. Confidentiality provided by network isolation, not protocol layer.

**Examples of integrator-scope endpoints** (not wire protocol):
- `POST /admin/enrollments/{id}/approve` — Admin approval (§8.3)
- `POST /admin/integrator/webhooks` — Webhook registration
- `GET /admin/devices` — Device listing
- `POST /admin/users/{id}/revoke` — Revoke user access

These endpoints are part of the integrator's application, not the Sigil wire protocol. Integrator implementations MAY use different auth schemes, endpoint paths, and transport security appropriate to their deployment environment.

---

## Appendix A: Envelope Byte Layout

### A.1 Request Envelope (Outer Layer)

```
Outer ciphertext (base64-encoded in JSON):
┌─────────────────────────────────────────────────────────┐
│ Ephemeral Public Key (33 bytes, compressed P-256)      │
├─────────────────────────────────────────────────────────┤
│ AES-GCM Nonce (12 bytes)                                │
├─────────────────────────────────────────────────────────┤
│ Ciphertext (variable, inner envelope encrypted)         │
├─────────────────────────────────────────────────────────┤
│ AES-GCM Tag (16 bytes)                                  │
└─────────────────────────────────────────────────────────┘
```

### A.2 Request Envelope (Inner Layer, Plaintext Before Encryption)

```json
{
  "client_public_key": "base64(33 bytes)",
  "payload": "{\"action\":\"...\",\"body\":{...},\"timestamp\":...,\"nonce\":\"...\",\"audience\":\"...\"}",
  "signature": "base64(64 bytes R||S)"
}
```

**Note:** `payload` is the canonical JSON string (not a nested object). Server parses after signature verification.

### A.3 Signature Input

```
Signed bytes:
┌─────────────────────────────────────────────────────────┐
│ Domain tag: "SIGIL-CONV-V1\x00" (14 bytes)             │
├─────────────────────────────────────────────────────────┤
│ Canonical JSON payload (variable)                       │
└─────────────────────────────────────────────────────────┘

Hash: SHA256(domain_tag || canonical_json)
Signature: ECDSA-P256-Sign(private_key, hash)
```

---

## Appendix B: Operator Deployment Recommendations

### B.1 HTTPS Deployment (Recommended)

```
Client <--HTTPS--> Load Balancer <--HTTP--> Sigil Service
         (TLS termination)
```

**Benefits:**
- HTTP/2 multiplexing
- Browser compatibility (WebSocket over HTTPS)
- Defense in depth

**TLS certificate:** Standard Let's Encrypt or commercial CA. Sigil does not rely on cert validation for authentication.

### B.2 HTTP Deployment (Supported)

```
Client <--HTTP--> Sigil Service
```

**Use cases:**
- Internal networks with IPsec or WireGuard
- Testing and development
- Air-gapped deployments

**Security:** All protocol security properties hold. No degradation.

### B.3 Corporate MITM Proxies

Sigil works correctly behind corporate MITM proxies (e.g., Zscaler, Palo Alto) that intercept HTTPS.

**How:** Protocol security does not depend on TLS. MITM proxy sees encrypted envelopes, cannot decrypt without client/server private keys.

**Pictogram verification:** User verifies server pictogram OOB (phone call, email) — proxy cannot forge.

---

**End of specification.**
