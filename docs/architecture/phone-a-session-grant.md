# Phone A Session Grant — v1

Status: approved design; grant parser, strict validation, Ed25519 verification bridge, and verified-session installer implemented. Production activation remains gated on the Phase 5 control-plane signing-key decision.

## Purpose

A Phone A session grant is the only accepted path for turning a pending Phone A device identity into runnable gateway credentials. A grant must be signed by Linko's control-plane signing key and bound to the exact Phone A public key that requested it.

The grant is not a replacement for WireGuard. It authorizes and configures one WireGuard peer session through the Linko relay.

## Trust boundary

- Phone A generates its WireGuard key pair locally.
- The private key remains encrypted in Android Keystore-backed pending storage and is never sent to the control plane.
- Phone A sends only its public key when requesting a session.
- The control plane signs the grant with an Ed25519 private signing key held server-side. That private signing key must never be shipped in the app or repository.
- The Android app verifies the Ed25519 signature against a pinned control-plane public key before creating GatewaySessionCredentials.
- The existing GatewayCredentialStore encrypts the resulting credentials at rest.
- Gateway startup continues to fail closed when there is no approved, valid credential record.

## Signed payload format

Use a deterministic binary format. All integers are unsigned big-endian unless stated otherwise. The signature is Ed25519 over the exact domain-separated payload bytes; do not parse and re-serialize before signature verification.

Domain separator (ASCII, including final NUL byte):

    LINKO_PHONE_A_SESSION_GRANT_V1\0

Payload fields, in this exact order:

| Field | Encoding | Validation |
|---|---|---|
| format_version | uint8 | Must equal 1 |
| grant_id | 16 bytes | Cryptographically random; not all zero |
| phone_a_public_key | 32 bytes | Must equal this device's pending public key |
| peer_public_key | 32 bytes | Not all zero; must not equal Phone A's public key |
| relay_session_id | 16 bytes | Not all zero |
| relay_host | uint16 byte length + UTF-8 | 1–253 bytes; valid DNS name or IPv4 literal; no URL scheme, path, or IPv6 literal |
| relay_udp_port | uint16 | 1–65535 |
| phone_a_tunnel_ipv4 | 4 bytes | Valid unicast IPv4 |
| peer_tunnel_ipv4 | 4 bytes | Valid unicast IPv4; different from Phone A address |
| mtu | uint16 | 576–1500 |
| issued_at_unix | int64 | Unix seconds; no more than 60 seconds in the future |
| expires_at_unix | int64 | Greater than now; later than issued_at; grant lifetime at most 24 hours |

The payload is followed by exactly 64 signature bytes. Reject unknown versions, truncated values, invalid UTF-8, extra trailing bytes, and payloads over the fixed maximum size.

## Verification order

1. Enforce total size bounds before allocating or parsing.
2. Split the final 64 bytes as the signature; all preceding bytes are the signed payload.
3. Verify Ed25519 using the app's pinned control-plane public key and the domain separator plus payload.
4. Parse the payload strictly and reject malformed or non-canonical fields.
5. Compare phone_a_public_key with the public key derived from the locally stored pending private key.
6. Validate grant ID, peer key, relay host/port, tunnel addresses and MTU.
7. Validate issued_at and expires_at using the device clock and the 60-second future-skew allowance.
8. Only after all checks pass, create GatewaySessionCredentials and save through GatewayCredentialStore.
9. Clear temporary private-key, session-ID and decoded grant buffers.
10. Start the gateway only through the existing GatewayService lifecycle.

Any failed check rejects the grant and leaves the existing credential store unchanged. Never fall back to unsigned configuration, user-supplied relay values, or a regenerated identity.

## Replay, replacement and revocation

- A grant is bound to one Phone A public key and one peer/session.
- The control plane must issue a fresh grant ID for every approval.
- The client must reject an already-consumed grant ID; persist the consumed ID alongside the encrypted credential record so process restarts cannot replay the same grant.
- Replacing a session requires an explicit new approval. Save the new verified record atomically before removing the old record.
- Revocation is delivered by the control plane in a later reliability/control-plane step; local expiry is always enforced even while offline.

## Implementation status\n\n- Go mobile exposes `VerifyPhoneASessionGrant`, using the Go standard-library Ed25519 verifier over the domain separator plus the exact payload bytes. This avoids relying on an Ed25519 JCA provider on Android 10.\n- Android validates the envelope size, signature, strict binary fields, Phone A identity binding, relay host/port, unicast tunnel addresses, MTU, and grant timestamps before creating credentials.\n- `PendingPhoneAKeyStore.withKeyPair` provides a synchronous callback and wipes decrypted key buffers after use. `PhoneASessionGrantInstaller` promotes only verified credentials into the existing encrypted `GatewayCredentialStore`.\n- Go tests cover valid signatures, modified payloads, and malformed key/signature sizes. Kotlin tests cover grant acceptance, invalid signatures, wrong device identity, expiry, future timestamps, excessive lifetime, unsupported versions, trailing bytes, invalid relay host, and MTU bounds.\n- The installer is not wired to a production endpoint and no signing public key is pinned yet. Replay-ID persistence must be included in the encrypted credential record before production pairing is enabled.\n\n## Dependency and rollout gate

The app currently has no production control-plane signing public key to pin. The public key must be created as part of Phase 5, while its private counterpart is stored as a server secret. Until that trust anchor exists, production grant verification must remain disabled and Phone A must continue displaying the expected “No approved Phone A session credentials are stored” state.

Do not add a placeholder key, accept a key supplied by the grant itself, or generate a new trust key on the phone. Those approaches would let an attacker self-sign a grant.
