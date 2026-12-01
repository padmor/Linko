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
