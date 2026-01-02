import { sm2 } from 'sm-crypto';

// Helper: convert hex string to Uint8Array
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function bytesToBase64(bytes) {
  let binary = '';
  const len = bytes.length;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const len = binary.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function hexToBase64(hex) {
  return bytesToBase64(hexToBytes(hex));
}

function base64ToHex(b64) {
  return bytesToHex(base64ToBytes(b64));
}

export function generateSM2KeyPair() {
  // sm2.generateKeyPairHex() returns { privateKey, publicKey }
  const pair = sm2.generateKeyPairHex();
  // publicKey is hex (uncompressed, probably starts with '04')
  return {
    privateKeyHex: pair.privateKey,
    publicKeyHex: pair.publicKey,
    // convenience base64 of public raw bytes
    publicKeyBase64: bytesToBase64(hexToBytes(pair.publicKey)),
  };
}

// Simple PEM wrappers. These are not full X.509 SPKI containers.
// For SPKI DER base64 you'll need a proper conversion (pkijs/jsrsasign).
export function makePublicPemFromHex(publicHex) {
  const b64 = bytesToBase64(hexToBytes(publicHex));
  const pem = `-----BEGIN PUBLIC KEY-----\n${b64}\n-----END PUBLIC KEY-----`;
  return pem;
}

export function makePrivatePemFromHex(privateHex) {
  const b = hexToBytes(privateHex);
  const b64 = bytesToBase64(b);
  const pem = `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----`;
  return pem;
}

// Encrypt private key PEM with passphrase using PBKDF2 + AES-GCM
export async function encryptPrivateKeyPem(privatePem, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const enc = new TextEncoder();
  const passkey = await crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  const derived = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: 100_000,
      hash: 'SHA-256',
    },
    passkey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );

  const data = enc.encode(privatePem);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, derived, data);

  return {
    ciphertext: bytesToBase64(new Uint8Array(ct)),
    iv: bytesToBase64(iv),
    salt: bytesToBase64(salt),
    kdf: 'PBKDF2',
    algo: 'AES-GCM',
    iterations: 100000,
    hash: 'SHA-256',
  };
}

export async function decryptPrivateKeyPem(encrypted, passphrase) {
  const enc = new TextEncoder();
  const passkey = await crypto.subtle.importKey('raw', enc.encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']);
  const salt = base64ToBytes(encrypted.salt);
  const iv = base64ToBytes(encrypted.iv);
  const derived = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: encrypted.iterations || 100000, hash: 'SHA-256' },
    passkey,
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt']
  );
  const ct = base64ToBytes(encrypted.ciphertext);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, derived, ct);
  const dec = new TextDecoder();
  return dec.decode(plain);
}

// New: encrypt/decrypt arbitrary string (use same scheme as encryptPrivateKeyPem)
export async function encryptString(str, passphrase) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const enc = new TextEncoder();
  const passkey = await crypto.subtle.importKey('raw', enc.encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']);
  const derived = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: 100000, hash: 'SHA-256' }, passkey, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, derived, enc.encode(str));
  return { ciphertext: bytesToBase64(new Uint8Array(ct)), iv: bytesToBase64(iv), salt: bytesToBase64(salt), iterations: 100000 };
}

export async function decryptString(encrypted, passphrase) {
  const enc = new TextEncoder();
  const passkey = await crypto.subtle.importKey('raw', enc.encode(passphrase), { name: 'PBKDF2' }, false, ['deriveKey']);
  const salt = base64ToBytes(encrypted.salt);
  const iv = base64ToBytes(encrypted.iv);
  const derived = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: encrypted.iterations || 100000, hash: 'SHA-256' }, passkey, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  const ct = base64ToBytes(encrypted.ciphertext);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, derived, ct);
  const dec = new TextDecoder();
  return dec.decode(plain);
}

export { hexToBytes, bytesToBase64, base64ToBytes, bytesToHex, hexToBase64, base64ToHex };
