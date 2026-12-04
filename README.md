# Polytech ID

**One ID. Proves it's you. No password.**

Polytech ID gives every human, app, and AI agent a signed identity that can't be faked or replayed.

Built by Mojere Augusta — Depolytech.

## How It Works

1. **Create your ID** — Your key is generated on your device. Your DID is derived from it: `did:polytech:z...`
2. **Sign a token** — Every login is a fresh signed token with a counter: `c=1`, then `c=2`, then `c=3`.
3. **Verify in seconds** — No password. No OTP. No central database to hack. Just fingerprint + signature + counter.

## What Gets Verified

- Syntax: Token matches POLYTECH1 v1 schema
- DID Binding: DID ID = `z` + lowercase fingerprint
- Fingerprint Audit: SHA-256(public key)[0:16] == `fp`
- Signature: Ed25519 signature over everything before `·sig=`
- Replay Protection: Counter must be greater than last seen

## Live Demo

Open `index.html` in your browser.

## Who It's For

- **Businesses:** Replace passwords with Polytech ID login.
- **Developers:** Give your AI agents a verifiable identity.
- **Fintech / Schools:** Issue verified IDs that can't be faked.

## Beta

Onboarding first 10 founders free during beta.
Contact: Mojere Augusta — [+2348149967842 / Mojereaugusta1@gmail.com]