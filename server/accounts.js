import { z } from 'zod';
import { initialProfile, profileSchema, usernameSchema } from './schema.js';
import { passwordBlocklist } from './password-blocklist.js';

const email = z.string().trim().toLowerCase().max(254).pipe(z.email());
// Provider bcrypt accepts at most 72 UTF-8 bytes; never truncate or normalize the actual credential.
export const passwordBlocklistReady=passwordBlocklist.available;
export const isAllowedPassword = value => typeof value === 'string' &&
  [...value].length >= 15 && Buffer.byteLength(value,'utf8') <= 72 &&
  !passwordBlocklist.matches(value) && !/^([\s\S])\1+$/u.test(value);
const password = z.string().refine(isAllowedPassword,'Use ao menos 15 caracteres, ate 72 bytes UTF-8, evitando senhas comuns.');
export const AGE_POLICY_VERSION='dwya-16plus-v1';
const ageBand=z.enum(['under16','age16','age17','adult']);
const ageDeclaration=z.strictObject({ageBand});
const signup = z.strictObject({ username: usernameSchema, email, password, ageBand });
const confirm = z.strictObject({ email, code: z.string().regex(/^\d{6,10}$/) });
const reset = confirm.extend({ password });
const emailRequest = z.strictObject({email});

export const parseSignup = input => signup.safeParse(input);
export const parseAgeDeclaration = input => ageDeclaration.safeParse(input);
export const parseConfirmation = input => confirm.safeParse(input);
export const parseEmailRequest = input => emailRequest.safeParse(input);
export const parseRecoveryReset = input => reset.safeParse(input);

export function accountDraft(username) {
  return profileSchema.parse({
    ...structuredClone(initialProfile), username, name: username, role: '', bio: '', location: '',
    available: false, availability: '', avatar: '', links: [],
    appearance: { ...initialProfile.appearance, banner: '', effect: 'none' },
    seo: { title: username, description: '', image: '' },
  });
}
