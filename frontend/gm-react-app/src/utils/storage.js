import { set, get } from 'idb-keyval';

export async function storeEncryptedPrivateKey(keyId, encryptedBlob) {
  await set(`privateKey:${keyId}`, encryptedBlob);
}

export async function getEncryptedPrivateKey(keyId) {
  return await get(`privateKey:${keyId}`);
}

export async function deleteEncryptedPrivateKey(keyId) {
  return await set(`privateKey:${keyId}`, undefined);
}
