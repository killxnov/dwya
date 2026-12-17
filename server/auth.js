import { randomBytes, scrypt, timingSafeEqual, createHash } from 'node:crypto';
import { promisify } from 'node:util';
const derive = promisify(scrypt);
export const digest = v => createHash('sha256').update(v).digest('hex');
export async function hashPassword(password) { const salt = randomBytes(16).toString('hex'); const key = await derive(password, salt, 64); return `${salt}:${key.toString('hex')}`; }
export async function verifyPassword(password, stored) { const [salt, hex] = stored.split(':'); const key = await derive(password, salt, 64); const expected = Buffer.from(hex, 'hex'); return expected.length === key.length && timingSafeEqual(expected, key); }
