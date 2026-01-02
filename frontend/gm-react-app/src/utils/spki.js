import * as asn1js from 'asn1js';
import { AlgorithmIdentifier, PublicKeyInfo } from 'pkijs';

// OIDs
const idEcPublicKey = '1.2.840.10045.2.1'; // id-ecPublicKey
const sm2CurveOid = '1.2.156.10197.1.301'; // sm2p256v1 OID

function hexToArrayBuffer(hex) {
  const len = hex.length / 2;
  const ab = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    ab[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return ab.buffer;
}

export function spkiDerBase64FromPublicHex(publicHex) {
  const pubBytes = new Uint8Array(hexToArrayBuffer(publicHex));

  // AlgorithmIdentifier for id-ecPublicKey with namedCurve param
  const algId = new AlgorithmIdentifier({
    algorithmId: idEcPublicKey,
    algorithmParams: new asn1js.ObjectIdentifier({ value: sm2CurveOid })
  });

  const spki = new PublicKeyInfo({
    algorithm: algId,
    subjectPublicKey: new asn1js.BitString({ valueHex: pubBytes.buffer })
  });

  const der = spki.toSchema().toBER(false);
  const binary = String.fromCharCode(...new Uint8Array(der));
  return btoa(binary);
}

export function derBase64ToPem(base64, label = 'PUBLIC KEY') {
  const wrap = base64.match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${wrap}\n-----END ${label}-----`;
}
