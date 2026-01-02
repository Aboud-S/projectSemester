import { sm2, sm3, sm4 } from 'sm-crypto';
import api from '../services/api';
import { getEncryptedPrivateKey } from './storage';
import { decryptString, hexToBase64 } from './crypto';

function hexToBytes(hex) {
  const len = hex.length / 2;
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

function base64ToHex(base64) {
  if (!base64) return null;
  const binary = atob(base64);
  let hex = '';
  for (let i = 0; i < binary.length; i++) {
    hex += binary.charCodeAt(i).toString(16).padStart(2, '0');
  }
  return hex;
}

function base64ToBytes(base64) {
  if (!base64) return null;
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function extractUncompressedFromSpkiHex(spkiHex) {
  if (!spkiHex) return null;
  // quick regex attempt
  const match = spkiHex.match(/04[a-f0-9]{128}/i);
  if (match) return match[0];

  // fallback: try extracting from bytes
  try {
    // convert hex to bytes
    const len = spkiHex.length / 2;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      bytes[i] = parseInt(spkiHex.substr(i * 2, 2), 16);
    }
    const extracted = extractUncompressedFromBytes(bytes);
    if (extracted) return extracted;
  } catch (e) {
    // ignore
  }

  // previous fallbacks
  if (spkiHex.length >= 130) {
    const tail = spkiHex.slice(-130);
    if (tail.startsWith('04')) return tail;
  }

  const idx = spkiHex.indexOf('04');
  if (idx >= 0 && spkiHex.length >= idx + 130) {
    return spkiHex.substr(idx, 130);
  }

  return null;
}

function extractUncompressedFromBytes(bytes) {
  if (!bytes || bytes.length < 65) return null;
  // search for 0x04 followed by 64 bytes
  for (let i = 0; i <= bytes.length - 65; i++) {
    if (bytes[i] === 0x04) {
      // ensure we have 65 bytes
      const slice = bytes.slice(i, i + 65);
      if (slice.length === 65) {
        return bytesToHex(slice);
      }
    }
  }
  return null;
}

function isValidUncompressedPublicHex(hex) {
  return typeof hex === 'string' && /^04[a-f0-9]{128}$/i.test(hex);
}

function isLikelySignatureHex(hex) {
  return typeof hex === 'string' && /^[a-f0-9]{128}$/i.test(hex);
}

function normalizeHex(input) {
  if (!input || typeof input !== 'string') return null;
  let s = input.trim();
  if (s.startsWith('0x') || s.startsWith('0X')) s = s.slice(2);
  s = s.replace(/[^a-fA-F0-9]/g, '').toLowerCase();
  if (s.length % 2 === 1) return null;
  return s;
}

function tryBase64ToHexIfNeeded(raw) {
  const normalized = normalizeHex(raw);
  if (normalized) return normalized;
  try {
    const hexFromB64 = base64ToHex(raw);
    const normalized2 = normalizeHex(hexFromB64);
    if (normalized2) return normalized2;
  } catch (e) {}
  return null;
}

// Parse DER-encoded ECDSA signature (ASN.1 SEQ {INT r, INT s}) from hex and return r||s (64+64 hex)
function derHexToRSHex(derHex) {
  if (!derHex || derHex.length < 10) return null;
  const b = hexToBytes(derHex);
  if (b[0] !== 0x30) return null; // not a sequence
  let idx = 1;
  let len = b[idx++];
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let i = 0; i < n; i++) {
      len = (len << 8) + b[idx++];
    }
  }
  if (b[idx++] !== 0x02) return null; // first INTEGER
  let rLen = b[idx++];
  const rBytes = b.slice(idx, idx + rLen);
  idx += rLen;
  if (b[idx++] !== 0x02) return null; // second INTEGER
  let sLen = b[idx++];
  const sBytes = b.slice(idx, idx + sLen);
  // strip leading zeros and pad to 32 bytes
  const stripLeading = (arr) => {
    let i = 0;
    while (i < arr.length - 1 && arr[i] === 0) i++;
    return arr.slice(i);
  };
  const rStripped = stripLeading(rBytes);
  const sStripped = stripLeading(sBytes);
  if (rStripped.length > 32 || sStripped.length > 32) return null;
  const r = new Uint8Array(32);
  r.set(rStripped, 32 - rStripped.length);
  const s = new Uint8Array(32);
  s.set(sStripped, 32 - sStripped.length);
  return bytesToHex(r) + bytesToHex(s);
}

export async function sendMessage({ recipientId, plainText, nonce, timestamp, username, passphrase }) {
  const encHexRecord = await getEncryptedPrivateKey(`${username}:hex`);
  if (!encHexRecord) throw new Error('No encrypted private key hex found for user');
  const privateKeyHex = await decryptString(encHexRecord, passphrase);

  const resp = await api.get(`/users/${recipientId}/public`);
  const data = resp.data || {};
  let recipientPublicHex = data.publicKeyHex || data.publicKeySpkiHex || data.publicKey || null;

  if (!recipientPublicHex) {
    const spkiBase64 = data.publicKeySpkiBase64 || null;
    if (spkiBase64) {
      try {
        const spkiHex = base64ToHex(spkiBase64);
        const extracted = extractUncompressedFromSpkiHex(spkiHex);
        if (extracted) recipientPublicHex = extracted;
      } catch (e) {}
    }
    if (!recipientPublicHex && data.publicKeyPem) {
      try {
        const pem = data.publicKeyPem;
        const b64 = pem.replace(/-----BEGIN PUBLIC KEY-----/g, '').replace(/-----END PUBLIC KEY-----/g, '').replace(/\s+/g, '');
        const spkiHex = base64ToHex(b64);
        const extracted = extractUncompressedFromSpkiHex(spkiHex);
        if (extracted) recipientPublicHex = extracted;
      } catch (e) {}
    }
  }

  recipientPublicHex = normalizeHex(recipientPublicHex);
  if (!isValidUncompressedPublicHex(recipientPublicHex)) {
    console.error('Recipient public key response:', data);
    throw new Error('Recipient public key not available or in unsupported format (expected uncompressed EC point hex starting with "04")');
  }

  const webcrypto = (typeof window !== 'undefined' && window.crypto) ? window.crypto : (typeof crypto !== 'undefined' ? crypto : null);
  if (!webcrypto || !webcrypto.getRandomValues) throw new Error('Web Crypto API not available');
  const sessionKeyBytes = webcrypto.getRandomValues(new Uint8Array(16));
  const sessionKeyHex = Array.from(sessionKeyBytes).map(b => b.toString(16).padStart(2, '0')).join('');

  const encryptedMessageHex = sm4.encrypt(plainText, sessionKeyHex);
  const encryptedMessageBase64 = hexToBase64(encryptedMessageHex);

  let encryptedSessionKeyHex;
  try {
    encryptedSessionKeyHex = sm2.doEncrypt(sessionKeyHex, recipientPublicHex, 1);
  } catch (e) {
    console.error('SM2 doEncrypt error', { e: e && e.message, sessionKeyHex, recipientPublicHexSample: recipientPublicHex ? (recipientPublicHex.slice(0, 8) + '...' + recipientPublicHex.slice(-8)) : null });
    throw new Error('Failed to encrypt session key with recipient public key');
  }
  const encryptedSessionKeyBase64 = hexToBase64(encryptedSessionKeyHex);

  const signatureHex = sm2.doSignature(plainText, privateKeyHex, { hash: false });
  const signatureBase64 = hexToBase64(signatureHex);

  const payload = {
    RecipientId: recipientId,
    EncryptedMessage: encryptedMessageBase64,
    EncryptedSessionKey: encryptedSessionKeyBase64,
    Signature: signatureBase64,
    Nonce: nonce,
    Timestamp: timestamp
  };

  const res = await api.post('/message/send', payload);
  return res.data;
}

export async function receiveMessage({ message, username, passphrase }) {
  if (!message) throw new Error('No message provided');

  const encHexRecord = await getEncryptedPrivateKey(`${username}:hex`);
  if (!encHexRecord) throw new Error('No encrypted private key hex found for user');
  const privateKeyHexRaw = await decryptString(encHexRecord, passphrase);
  if (!privateKeyHexRaw) throw new Error('Failed to decrypt private key with provided passphrase');

  let privateKeyHex = tryBase64ToHexIfNeeded(privateKeyHexRaw);
  if (!privateKeyHex || privateKeyHex.length !== 64) {
    console.error('Decrypted private key invalid', { raw: privateKeyHexRaw, normalized: privateKeyHex });
    throw new Error('Decrypted private key appears invalid (expected 64 hex chars). Check passphrase and stored key format.');
  }

  // Determine sender public key: prefer server key when available, fallback to inline PEM/publicKey fields
  const senderId = message.SenderId || message.senderId || message.sender || null;
  let senderPublicHexRaw = message.SenderPublic || message.senderPublic || message.senderPublicKeyHex || message.senderPublicKey || null;

  // If inline PEM/certificate present, try extract uncompressed point
  if (typeof senderPublicHexRaw === 'string' && (senderPublicHexRaw.includes('BEGIN PUBLIC KEY') || senderPublicHexRaw.includes('BEGIN CERTIFICATE'))) {
    try {
      const b64 = senderPublicHexRaw.replace(/-----BEGIN PUBLIC KEY-----/g, '').replace(/-----END PUBLIC KEY-----/g, '').replace(/-----BEGIN CERTIFICATE-----/g, '').replace(/-----END CERTIFICATE-----/g, '').replace(/\s+/g, '');
      const spkiHex = base64ToHex(b64);
      const extracted = extractUncompressedFromSpkiHex(spkiHex);
      if (extracted) senderPublicHexRaw = extracted;
    } catch (e) {
      // ignore and allow fallback
    }
  }

  // If senderId is provided, prefer canonical key from server (override inline if server provides usable key)
  if (senderId) {
    try {
      const resp = await api.get(`/users/${senderId}/public`);
      const data = resp.data || {};
      let fetched = data.publicKeyHex || data.publicKeySpkiHex || data.publicKey || null;
      if (!fetched) {
        const spkiBase64 = data.publicKeySpkiBase64 || null;
        if (spkiBase64) {
          try {
            const spkiHex = base64ToHex(spkiBase64);
            const extracted = extractUncompressedFromSpkiHex(spkiHex);
            if (extracted) fetched = extracted;
          } catch (e) {}
        }
        if (!fetched && data.publicKeyPem) {
          try {
            const pem = data.publicKeyPem;
            const b64 = pem.replace(/-----BEGIN PUBLIC KEY-----/g, '').replace(/-----END PUBLIC KEY-----/g, '').replace(/\s+/g, '');
            const spkiHex = base64ToHex(b64);
            const extracted = extractUncompressedFromSpkiHex(spkiHex);
            if (extracted) fetched = extracted;
          } catch (e) {}
        }
      }
      if (fetched) {
        senderPublicHexRaw = fetched;
      }
    } catch (e) {
      console.warn('Failed to fetch sender public key from server; using inline key if available', e && e.message);
    }
  }

  const senderPublicHex = normalizeHex(senderPublicHexRaw);
  if (!isValidUncompressedPublicHex(senderPublicHex)) {
    console.error('Sender public key response or raw:', { raw: senderPublicHexRaw });
    throw new Error('Sender public key not available or in unsupported format (expected uncompressed EC point hex starting with "04").');
  }

  const encSessionKeyB64 = message.EncryptedSessionKey || message.encryptedSessionKey || message.encryptedSessionKeyBase64 || message.EncryptedSessionKeyBase64;
  const encMessageB64 = message.EncryptedMessage || message.encryptedMessage || message.encryptedMessageBase64 || message.EncryptedMessageBase64;
  const sigB64 = message.Signature || message.signature || message.SignatureBase64 || message.signatureBase64;

  if (!encSessionKeyB64) throw new Error('Encrypted session key missing from message');
  if (!encMessageB64) throw new Error('Encrypted message missing from message');
  if (!sigB64) throw new Error('Signature missing from message');

  const tryDecodeHexVariants = (b64) => {
    const asRawHex = base64ToHex(b64); // hex of bytes
    let asAscii = null;
    try {
      const decoded = atob(b64);
      const normalizedAscii = normalizeHex(decoded);
      if (normalizedAscii) asAscii = normalizedAscii;
    } catch (e) {}
    return { asRawHex: normalizeHex(asRawHex), asAscii };
  };

  const encSessionVariants = tryDecodeHexVariants(encSessionKeyB64);
  const encMessageVariants = tryDecodeHexVariants(encMessageB64);
  const sigVariants = tryDecodeHexVariants(sigB64);

  let encryptedSessionKeyHex = encSessionVariants.asRawHex || encSessionVariants.asAscii;
  let encryptedMessageHex = encMessageVariants.asRawHex || encMessageVariants.asAscii;
  let signatureHex = sigVariants.asRawHex || sigVariants.asAscii;

  if (!encryptedSessionKeyHex) throw new Error('Failed to decode encrypted session key from base64');
  if (!encryptedMessageHex) throw new Error('Failed to decode encrypted message from base64');
  if (!signatureHex) throw new Error('Failed to decode signature from base64');

  // 4. Decrypt session key
  let sessionKeyHex = null;
  const cipherModes = [1, 0];
  for (const mode of cipherModes) {
    try {
      sessionKeyHex = sm2.doDecrypt(encryptedSessionKeyHex, privateKeyHex, mode);
      if (sessionKeyHex) break;
    } catch (e) {
      // try next mode
    }
  }
  if (!sessionKeyHex) {
    console.error('SM2 doDecrypt failed for all cipher modes', { encryptedSessionKeyHexSample: encryptedSessionKeyHex.slice(0, 24) + '...', privateKeyHexSample: privateKeyHex.slice(0, 8) + '...' + privateKeyHex.slice(-8) });
    throw new Error('Failed to SM2-decrypt session key. Input data or private key may be invalid or in unsupported format');
  }

  // 5. Decrypt message using SM4 and the session key
  let decryptedMessage;
  try {
    decryptedMessage = sm4.decrypt(encryptedMessageHex, sessionKeyHex);
  } catch (e) {
    console.error('SM4 decrypt error', { e: e && e.message, encryptedMessageHexSample: encryptedMessageHex.slice(0, 24) + '...', sessionKeyHex });
    throw new Error('Failed to SM4-decrypt message using session key');
  }

  // 6. Verify signature using sender public key (SM2)
  let isSignatureValid = false;
  // attempt direct verify first
  try {
    if (typeof sm2.doVerifySignature === 'function') {
      isSignatureValid = sm2.doVerifySignature(decryptedMessage, signatureHex, senderPublicHex, { hash: false });
    } else if (typeof sm2.doVerify === 'function') {
      isSignatureValid = sm2.doVerify(decryptedMessage, signatureHex, senderPublicHex, { hash: false });
    } else {
      throw new Error('No SM2 verify function available in sm-crypto');
    }
  } catch (e) {
    // if signature looks like DER (starts with 30), try converting to r||s
    const sigNormalized = signatureHex.replace(/[^a-f0-9]/ig, '');
    if (sigNormalized.startsWith('30')) {
      const rs = derHexToRSHex(sigNormalized);
      if (rs) {
        try {
          if (typeof sm2.doVerifySignature === 'function') {
            isSignatureValid = sm2.doVerifySignature(decryptedMessage, rs, senderPublicHex, { hash: false });
          } else if (typeof sm2.doVerify === 'function') {
            isSignatureValid = sm2.doVerify(decryptedMessage, rs, senderPublicHex, { hash: false });
          }
        } catch (e2) {
          console.error('DER->r||s verify attempt failed', e2 && e2.message);
        }
      }
    }
  }

  if (!isSignatureValid) {
    console.error('Signature verification failed', { signatureHexSample: signatureHex.slice(0, 16) + '...', senderPublicHexSample: senderPublicHex.slice(0, 8) + '...' + senderPublicHex.slice(-8), decryptedMessageSample: decryptedMessage.slice(0, 32) + '...' });
  }

  return {
    decryptedMessage,
    isSignatureValid
  };
}
