# Linko development signing identity

This identity is only for local development grant tests. It is not the production
control-plane signing identity and must never be accepted by a production build.

## Generate on the developer's Windows laptop

From the repository's `core` directory, run:

```powershell
go run ./cmd/linko-dev-keygen
```

The command stores the Ed25519 private key and public key under the current
Windows user's configuration directory:

```text
%AppData%\Linko\dev-signing\ed25519-private.pem
%AppData%\Linko\dev-signing\ed25519-public.txt
```

The private key is written as PKCS#8 PEM, is never printed, and is created
without overwrite. The public key is printed as Base64 and saved separately.
The directory is under the current user's profile; keep the Windows account
protected and do not copy the private-key file into the repository, chat, or
the phone.

If the command says a key already exists, stop and use the existing identity.
Do not delete or regenerate it just to clear the message.

## What to share

Only the Base64 public key may be shared with the development-build setup.
Never share `ed25519-private.pem`.

This generator does not pin the key in the Android app, create grants, or enable
gateway startup. Those are separate modules. Production builds must not trust
this development key.


## Generate a signed Phone A development grant

After Module 1 has created the local signing identity, run the grant generator
from the repository's `core` directory. Use the Phone A public key shown by the
Linko app and a temporary Phone B WireGuard public key. Supply the relay and
tunnel values agreed for the test:

```powershell
go run ./cmd/linko-dev-grant `
  -phone-a-public-key "PHONE_A_WIREGUARD_PUBLIC_KEY" `
  -peer-public-key "TEMPORARY_PHONE_B_PUBLIC_KEY" `
  -relay-host "YOUR_RELAY_HOST" `
  -relay-port 51820 `
  -phone-a-ip 10.77.0.1 `
  -peer-ip 10.77.0.2 `
  -mtu 1280 `
  -lifetime 1h
```

The command signs the exact v1 binary payload with the local Ed25519 private
key and prints a Base64 envelope. To save it instead, add
`-out .\\phone-a-test-grant.txt`; the output file is created without
overwriting an existing file.

The generator creates fresh random grant and relay-session IDs, limits grant
life to 24 hours, validates keys, relay address, tunnel addresses, port and
MTU, and never prints the private signing key. Keep the generated grant
private because it is a temporary test approval.

**Important:** this module only creates a signed grant. The Android app does
not yet trust this development public key, and the installer is not connected
to an import flow. Do not try to install the grant or expect Phone A gateway
startup yet. Production trust remains gated on Phase 5.
