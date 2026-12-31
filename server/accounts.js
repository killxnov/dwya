import { z } from 'zod';
import { initialProfile, profileSchema, usernameSchema } from './schema.js';
import { passwordBlocklist } from './password-blocklist.js';
import { termsVersionSchema } from './signup-terms.js';

const email = z.string().trim().toLowerCase().max(254).pipe(z.email());
// Provider bcrypt accepts at most 72 UTF-8 bytes; never truncate or normalize the actual credential.
export const passwordBlocklistReady=passwordBlocklist.available;
export const USER_PASSWORD_MIN=8, ADMIN_PASSWORD_MIN=15;
const allowedPassword = (value,min) => typeof value === 'string' &&
  [...value].length >= min && Buffer.byteLength(value,'utf8') <= 72 &&
  !passwordBlocklist.matches(value) && !/^([\s\S])\1+$/u.test(value);
export const isAllowedPassword=value=>allowedPassword(value,USER_PASSWORD_MIN);
export const isAllowedAdminPassword=value=>allowedPassword(value,ADMIN_PASSWORD_MIN);
const password = z.string().refine(isAllowedPassword,'Use ao menos 8 caracteres e uma senha pouco comum.');
const signup = z.strictObject({ username: usernameSchema, email, password,passwordConfirmation:z.string().min(1).max(256),termsAccepted:z.literal(true),termsVersion:termsVersionSchema })
 .refine(input=>input.password===input.passwordConfirmation,{path:['passwordConfirmation'],message:'As senhas precisam ser iguais.'})
 .transform(({passwordConfirmation,...input})=>input);
const confirm = z.strictObject({ email, code: z.string().regex(/^\d{6,10}$/) });
const reset = confirm.extend({ password });
const emailRequest = z.strictObject({email});

export const parseSignup = input => signup.safeParse(input);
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
