import { post } from '@/services/api'

type Descriptor = Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string }
type Creation = Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & {
  challenge: string
  user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string }
  excludeCredentials?: Descriptor[]
}
type Request = Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
  challenge: string
  allowCredentials?: Descriptor[]
}

function decode(value: string): ArrayBuffer {
  const b64 = value.replaceAll('-', '+').replaceAll('_', '/')
  const padded = b64.padEnd(Math.ceil(b64.length / 4) * 4, '=')
  const raw = atob(padded)
  return Uint8Array.from(raw, c => c.charCodeAt(0)).buffer
}

function encode(buffer: ArrayBuffer) {
  let raw = ''
  for (const byte of new Uint8Array(buffer)) raw += String.fromCharCode(byte)
  return btoa(raw).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function descriptor(item: Descriptor) {
  return { ...item, id: decode(item.id) }
}

function serialize(key: Credential | null) {
  if (!(key instanceof PublicKeyCredential)) throw new Error('未获取到 Passkey')
  const r = key.response
  const clientDataJSON = encode(r.clientDataJSON)
  const extensions = key.getClientExtensionResults()
  const base = { id: key.id, rawId: encode(key.rawId), type: key.type, extensions }
  if (r instanceof AuthenticatorAttestationResponse) {
    return { ...base, response: {
      clientDataJSON, attestationObject: encode(r.attestationObject), transports: r.getTransports?.(),
    } }
  }
  if (!(r instanceof AuthenticatorAssertionResponse)) throw new Error('无效的认证响应')
  return { ...base, response: {
    clientDataJSON, authenticatorData: encode(r.authenticatorData), signature: encode(r.signature),
    userHandle: r.userHandle ? encode(r.userHandle) : null,
  } }
}

export async function authenticate(label?: string, setupToken?: string) {
  if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials)
    throw new Error('请使用支持 WebAuthn 的浏览器，通过 HTTPS 或 localhost 访问')
  if (label !== undefined) {
    const payload: { label: string; setup_token?: string } = { label }
    if (setupToken) payload.setup_token = setupToken
    const { reg_id, publicKey: p } = await post<{ reg_id: string; publicKey: Creation }>('auth/register/start', payload)
    const credential = serialize(await navigator.credentials.create({ publicKey: {
      ...p, challenge: decode(p.challenge), user: { ...p.user, id: decode(p.user.id) },
      excludeCredentials: p.excludeCredentials?.map(descriptor),
    } }))
    return post<{ ok: boolean; label: string }>('auth/register/finish', { reg_id, credential })
  }
  const { auth_id, publicKey: p } = await post<{ auth_id: string; publicKey: Request }>('auth/login/start')
  const credential = serialize(await navigator.credentials.get({ publicKey: {
    ...p, challenge: decode(p.challenge), allowCredentials: p.allowCredentials?.map(descriptor),
  } }))
  return post('auth/login/finish', { auth_id, credential })
}
