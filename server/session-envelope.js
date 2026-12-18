import { createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { CompactEncrypt, compactDecrypt, SignJWT, jwtVerify } from 'jose';

const issuer = 'dwya-session';
const ttl = 12 * 60 * 60;
const maxCookieValue = 3800;
const jwtType = 'dwya-session+jwt';
const encryption = { alg: 'dir', enc: 'A256GCM', cty: 'JWT' };
const kinds = ['access', 'refresh'];
const text = new TextEncoder();
const decode = new TextDecoder('utf-8', { fatal: true });
const now = () => Math.floor(Date.now() / 1000);

export function createSessionCodec(master) {
  if (typeof master !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(master)) return null;
  const bytes = Buffer.from(master, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== master) return null;
  const key = purpose => new Uint8Array(hkdfSync('sha256', bytes, 'dwya-session-v1', purpose, 32));
  const signing = key('jws-signature');
  const sealing = key('jwe-encryption');
  const csrfKey = key('csrf-token');
  const csrf = sid => createHmac('sha256', csrfKey).update(sid).digest('hex');

  async function pack(kind, value, context) {
    if (typeof value !== 'string' || !value) throw new Error('Incomplete provider session');
    const jws = await new SignJWT({ v: 1, sid: context.sid, value })
      .setProtectedHeader({ alg: 'HS256', typ: jwtType })
      .setIssuer(issuer).setAudience('dwya:' + kind).setSubject(context.sub)
      .setIssuedAt(context.iat).setExpirationTime(context.exp).sign(signing);
    const sealed = await new CompactEncrypt(text.encode(jws)).setProtectedHeader(encryption).encrypt(sealing);
    if (sealed.length > maxCookieValue) throw new Error('Provider session exceeds cookie capacity');
    return sealed;
  }

  async function unpack(kind, cookie) {
    if (typeof cookie !== 'string' || !cookie || cookie.length > maxCookieValue) throw new Error('Invalid session cookie');
    const { plaintext, protectedHeader } = await compactDecrypt(cookie, sealing, {
      keyManagementAlgorithms: ['dir'], contentEncryptionAlgorithms: ['A256GCM'],
    });
    if (protectedHeader.cty !== encryption.cty) throw new Error('Invalid session envelope');
    const { payload } = await jwtVerify(decode.decode(plaintext), signing, {
      algorithms: ['HS256'], typ: jwtType, issuer, audience: 'dwya:' + kind,
      requiredClaims: ['sub', 'iat', 'exp', 'sid'], maxTokenAge: ttl,
    });
    if (payload.v !== 1 || typeof payload.sub !== 'string' || !payload.sub ||
        typeof payload.sid !== 'string' || !/^[0-9a-f]{64}$/.test(payload.sid) ||
        typeof payload.value !== 'string' || !payload.value ||
        !Number.isInteger(payload.iat) || !Number.isInteger(payload.exp) ||
        payload.exp <= payload.iat || payload.exp - payload.iat > ttl) throw new Error('Invalid session claims');
    return payload;
  }

  return {
    async seal(session, providerUserId, previous = null) {
      if (typeof providerUserId !== 'string' || !providerUserId) throw new Error('Missing authenticated user');
      const prior = previous || { sid: randomBytes(32).toString('hex'), iat: now() };
      if ((previous && previous.sub !== providerUserId) || (previous && previous.exp <= now())) {
        throw new Error('Invalid session rotation');
      }
      const context = { sid: prior.sid, sub: providerUserId, iat: prior.iat, exp: previous?.exp ?? prior.iat + ttl };
      const cookies = await Promise.all(kinds.map(kind => pack(kind, session[kind + '_token'], context)));
      return { cookies, csrf: csrf(context.sid), maxAge: (context.exp - now()) * 1000 };
    },
    async open(cookies) {
      try {
        const [access, refresh] = await Promise.all(kinds.map((kind, index) => unpack(kind, cookies[index])));
        if (access.sid !== refresh.sid || access.sub !== refresh.sub || access.iat !== refresh.iat || access.exp !== refresh.exp) return null;
        return { access: access.value, refresh: refresh.value, sid: access.sid, sub: access.sub,
          iat: access.iat, exp: access.exp, csrf: csrf(access.sid) };
      } catch {
        return null;
      }
    },
  };
}
