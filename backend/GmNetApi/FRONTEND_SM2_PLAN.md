Frontend plan for SM2 key generation and registration (React)

Overview
- Client generates SM2 key pair and self-signed certificate or requests server to sign the certificate using provided public key.
- Client sends PublicKey and Certificate (PEM or base64) in registration request. Private key never leaves the client.

Steps for implementation (React)

1. Add cryptography library
   - Use WebCrypto where possible, otherwise use a JS library for SM2 (eg `sm-crypto` or `gm-crypto` if available).
   - Install: `npm install sm-crypto` (or chosen library)

2. Key generation component
   - Create a component `GenerateKeys.tsx` that:
     - Generates SM2 key pair on user's device.
     - Exports public key and private key in PEM or base64 format.
     - Stores private key in IndexedDB (via `idb-keyval`) or browser `localStorage` (prefer IndexedDB and encrypted with a passphrase) and never transmit it.

3. Self-signed certificate generation
   - Option A (client-side certificate): Use a JS library to construct a simple self-signed certificate (X.509). If no reliable library, store a JSON object containing username, public key and timestamp and sign it with user's private key to prove ownership.
   - Option B (server-signed certificate): Send only public key to server registration endpoint and server returns a generated certificate (server will sign it with CA key). In this approach client still keeps private key locally.

4. Registration flow
   - On registration form submission:
     - Generate keys (or use existing stored keys).
     - Create certificate (self-signed) or request server to build certificate by calling `POST /api/cert/create` with public key.
     - Send `POST /api/auth/register` with body: { username, password, publicKey: <base64|pem>, certificate: <pem|base64> }

5. Private key storage
   - Store private key in IndexedDB using `idb-keyval` and encrypt the key using a passphrase derived from user password (PBKDF2) before storage.
   - Provide export/download option for users to backup their private key.

6. Signing and crypto operations
   - For operations requiring signatures, sign messages client-side using the stored private key and send signatures to server for verification.
   - Use the server's `Sm2SignatureService` to verify signatures by parsing publicKey/certificate stored on server.

7. UX and security
   - Show clear messages about private key ownership: "Private key remains in your device only".
   - Provide ability to rotate keys and re-register publicKey/certificate.
   - Offer manual private key backup and recovery instructions.

API considerations
- Ensure backend `POST /api/auth/register` accepts `PublicKey` and `Certificate` fields.
- Optionally add `POST /api/cert/create` to let server produce a signed certificate from the submitted public key.

Example sequence (client):
1. Generate SM2 keypair.
2. Derive PEM/base64 public key.
3. Create self-signed cert or request server cert.
4. POST /api/auth/register { username, password, publicKey, certificate }
5. Store private key locally encrypted.

Security notes
- Never transmit private key.
- If storing private key encrypted, use a strong KDF and user's passphrase.
- Consider WebAuthn or hardware-backed keys for stronger protection.

This document provides the steps and recommendations to implement SM2 key generation and registration in React frontend.
