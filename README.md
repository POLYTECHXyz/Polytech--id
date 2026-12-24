# Polytech ID

**One ID. Proves it's you. No password.**

Polytech ID gives you a signed identity that lives on your device. You create a key, you sign a fresh challenge to prove it is you, and anyone can verify that signature with your public key.

Built by EDE MOJERE AUGUSTA - Depolytech

**Live demo:** [https://polytechxyz.github.io/Polytech--id/](https://polytechxyz.github.io/Polytech--id/)

## What it is

This is not a hardcoded check. There is no list of IDs on the page and no password to steal.

Your identity is a real cryptographic keypair made in your browser:

- Private key: stays on your device, never leaves it, cannot be exported
- Public key: safe to share, used by anyone to verify you
- ID: derived from your public key, so the same key always gives the same ID

Example format:
- ID: `Poly-2026-A3F9`
- DID: `did:polytech:<sha256 hash of your public key>`

## How It Works

### 1. Create your ID
Your device generates an ECDSA P-256 keypair with the Web Crypto API.

- Private key is saved in IndexedDB as non-exportable
- Public key is exported as JWK
- Your public key is hashed with SHA-256
- Your ID is `Poly-<year>-<first 4 chars of hash>`
- Your DID is `did:polytech:<full hash>`

No name, phone number, email, or password is needed to create the key. The name you type is only a display label on your ID card.

### 2. Prove it's you
To prove it is you, you do not send your private key. You sign a challenge.

The site creates a fresh challenge every time:
`polytech-challenge-<timestamp>-<random hex>`

You sign it with your private key using ECDSA with SHA-256. The result is a Base64 signature.

Because the challenge includes a timestamp and random value, an old signature cannot be replayed for a new challenge.

### 3. Verify anyone
Anyone can verify you with 3 things:
1. Your public key (JWK JSON)
2. The exact challenge that was signed
3. The signature (Base64)

They import your public key and check the signature. If it matches, it says VERIFIED. If you change even one letter in the challenge, it says FAILED.

## How to use it

### Create an ID
1. Open the live site
2. Enter a display name
3. Tap **Create My ID**
4. Your ID card appears with your ID, DID, fingerprint, and public key

### Prove it is you
1. Go to **3. Prove It's You**
2. Tap **Sign A New Challenge**
3. Copy the challenge, signature, and your public key
4. Share those 3 things with anyone

### Verify someone else
1. Go to **4. Verify Anyone**
2. Paste their public key, challenge, and signature
3. Tap **Verify Signature**

### Delete an ID
Tap **Delete ID From This Device**. This deletes the private key from IndexedDB and the metadata from localStorage. This cannot be undone.

## Test replay protection

1. Sign a challenge and verify it. It will say VERIFIED.
2. Change one letter in the challenge and verify again with the same signature.
3. It will say FAILED. That is replay protection working.

## Security notes

- Your private key never leaves your device. Nothing is sent anywhere unless you choose **Polytech Cloud sign-in**, which sends only your public key, DID and fingerprint.
- Sharing your public key is safe. Sharing a signature is safe for that one challenge only.
- Never share anything called a private key. This site never shows you one, because it is stored as non-exportable.
- Anyone who copies your public key or ID still cannot sign as you.

## Limitations

This is a device-bound demo identity, not a government ID.

- Your ID lives in one browser on one device. Opening the site on another phone or laptop will show No ID yet, because that device has a different key.
- If you clear site data, your private key is gone and you must create a new ID. There is no recovery and no reset.
- Local verification happens in the browser with the public key you provide. Optional cloud sign-in uses a Supabase backend (see below).
- Do not use this for official school, bank, or government verification.

## Tech stack

- Single file: `index.html`
- HTML + CSS + JavaScript, no libraries
- Web Crypto API: `ECDSA P-256` + `SHA-256`
- Storage: `IndexedDB` for private key, `localStorage` for public metadata
- Hosting: GitHub Pages, HTTPS

## Project files

- `index.html`: The full app. Create, sign, and verify.
- `README.md`: This file.

## Run it locally

1. Download `index.html`
2. Open it in Chrome or Edge over HTTPS or localhost
3. Create an ID and test signing

Web Crypto requires a secure context, so it works best on GitHub Pages HTTPS.

## Polytech Cloud sign-in (optional)

Passwordless sign-in backed by Supabase. No passwords, no emails, no codes. The device proves it holds its key by signing a one-time challenge.

1. The page asks for a challenge for your DID (`action: "challenge"`).
2. Your device signs it with your private key (ECDSA P-256, SHA-256).
3. The server checks the signature (`action: "authenticate"`). On first use it registers your public key; after that it always checks against the stored key.
4. It returns a session token that is valid for 7 days. The server stores only a SHA-256 hash of the token.

Each challenge expires after 5 minutes and works once, so replayed signatures are rejected.

### Backend files

- `supabase/migrations/20261216053720_passwordless_signin_tables.sql`: tables `identities`, `auth_challenges`, `identity_sessions` and `sign_in_events`, with Row Level Security and the `consume_challenge` function
- `supabase/functions/polytech-auth/index.ts`: Edge Function with the actions `challenge`, `authenticate`, `session` and `signout`

Endpoint: `https://dlvnhzjgfeampncyhrjg.supabase.co/functions/v1/polytech-auth`

## License

MIT - Free to use, learn from, and build on.
