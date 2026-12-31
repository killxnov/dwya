import { randomBytes, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const derive = promisify(scrypt);
export const digest = v => createHash('sha256').update(v).digest('hex');
const scryptOptions={N:32768,r:8,p:3,maxmem:64*1024*1024};
export async function hashPassword(password) {
  const salt=randomBytes(16).toString('hex'),key=await derive(password,salt,64,scryptOptions);
  return 'scrypt-v2:'+salt+':'+key.toString('hex');
}
export function needsPasswordRehash(stored) {return typeof stored==='string'&&/^[a-f0-9]{32}:[a-f0-9]{128}$/i.test(stored);}
export async function verifyPassword(password,stored) {
  if(typeof password!=='string'||typeof stored!=='string')return false;
  const current=/^scrypt-v2:[a-f0-9]{32}:[a-f0-9]{128}$/i.test(stored),legacy=needsPasswordRehash(stored);
  if(!current&&!legacy)return false;
  const [salt,hex]=stored.split(':').slice(-2),key=current?await derive(password,salt,64,scryptOptions):await derive(password,salt,64);
  return timingSafeEqual(Buffer.from(hex,'hex'),key);
}

export function loginCredentials(body) {
  const { identifier, email: legacyEmail, password } = body || {};
  const email = identifier ?? legacyEmail;
  if (typeof email !== 'string' || typeof password !== 'string' || email.length > 254 || password.length > 256) return null;
  const normalized = email.trim().toLowerCase();
  return normalized && password ? { email: normalized, password } : null;
}

export function sessionCookieAttributes(secure) {
  return { httpOnly: true, secure, sameSite: 'strict', path: '/' };
}

const csrfPattern = /^[0-9a-f]{64}$/;
export const isCsrfToken = value => typeof value === 'string' && csrfPattern.test(value);

export function matchesCsrfToken(expected, submitted) {
  return isCsrfToken(expected) && isCsrfToken(submitted) &&
    timingSafeEqual(Buffer.from(expected, 'hex'), Buffer.from(submitted, 'hex'));
}

export function configuredOrigin(value, secure) {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.origin !== value || (url.protocol !== 'https:' && (secure || url.protocol !== 'http:'))) return null;
    return url.origin;
  } catch {
    return null;
  }
}

export function authServiceStatus(error) {
  if (error?.status === 429) return 429;
  if (error?.name === 'AuthRetryableFetchError' || error?.status === 0 || error?.status >= 500) return 503;
  return null;
}
