

import { api } from './client'

let cachedKey: CryptoKey | null = null

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const b64 = pem
    .replace(/-----BEGIN PUBLIC KEY-----/, '')
    .replace(/-----END PUBLIC KEY-----/, '')
    .replace(/\s+/g, '')
  const bin = atob(b64)
  const buf = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i)
  return buf.buffer
}

async function getPublicKey(): Promise<CryptoKey | null> {
  if (cachedKey) return cachedKey
  try {
    const { data } = await api.get<{ public_key: string }>('/api/v1/auth/pubkey')
    const der = pemToArrayBuffer(data.public_key)
    cachedKey = await crypto.subtle.importKey(
      'spki',
      der,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt'],
    )
    return cachedKey
  } catch {
    return null
  }
}

export async function encryptCredentials(username: string, password: string): Promise<string | null> {
  if (!window.crypto?.subtle) return null
  const key = await getPublicKey()
  if (!key) return null
  try {
    const payload = new TextEncoder().encode(JSON.stringify({ username, password }))
    const cipher = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, payload)
    
    const bytes = new Uint8Array(cipher)
    let bin = ''
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i])
    return btoa(bin)
  } catch {
    return null
  }
}
