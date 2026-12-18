import { z } from 'zod';
import { initialProfile, profileSchema, usernameSchema } from './schema.js';

const email = z.string().trim().toLowerCase().max(254).pipe(z.email());
const password = z.string().min(12).max(256);
const signup = z.object({ username: usernameSchema.min(3), email, password });
const confirm = z.object({ email, code: z.string().regex(/^\d{6,10}$/) });

export const parseSignup = input => signup.safeParse(input);
export const parseConfirmation = input => confirm.safeParse(input);

export function accountDraft(username) {
  return profileSchema.parse({
    ...structuredClone(initialProfile), username, name: username, role: '', bio: '', location: '',
    available: false, availability: '', avatar: '', links: [],
    appearance: { ...initialProfile.appearance, banner: '', effect: 'none' },
    seo: { title: username, description: '', image: '' },
  });
}
