import { z } from 'zod';
import { existingUsernameSchema } from './schema.js';
import { safeLinkUrl } from '../src/profile-safety.js';

// Public intake contract. No status here is an
// identity, legal validity, age, content or authority determination.
const reportKinds = ['child_safety','harassment','privacy','impersonation','illegal_content','other'];
const id = z.string().uuid().transform(v=>v.toLowerCase());
const username = existingUsernameSchema.transform(v=>v.toLowerCase());
const shortText = (max,min=0) => z.string().trim().min(min).max(max).refine(v=>!/[\u0000-\u0008\u000b-\u001f\u007f]/u.test(v));
export const reportVersionSchema = id;
export const referenceSchema = z.discriminatedUnion('kind',[
 z.strictObject({kind:z.literal('whole_profile')}),
 z.strictObject({kind:z.literal('profile_text'),field:z.enum(['name','bio','role','location','availability'])}),
 z.strictObject({kind:z.literal('profile_media'),field:z.enum(['avatar','banner','seo_image'])}),
 z.strictObject({kind:z.literal('link'),linkId:id}),
 z.strictObject({kind:z.literal('link_icon'),linkId:id})
]);
const base={username,category:z.enum(reportKinds),description:shortText(800).optional(),
 observedVersion:reportVersionSchema.optional(),reference:referenceSchema.optional()};
const reporterRole=z.enum(['victim','representative','public_prosecutor','police','rights_entity','other']);
const intakeSchema=z.discriminatedUnion('kind',[
 z.strictObject({...base,kind:z.literal('signal')}),
 z.strictObject({...base,kind:z.literal('formal'),reporterName:shortText(120,1),
  reporterEmail:z.string().trim().toLowerCase().max(254).pipe(z.email()),
  reporterRole:reporterRole.optional()})
]);
export const parseModerationIntake = raw=>intakeSchema.safeParse(raw);
export function initialIntakeReview(intake){
 // The contact and claimed role remain UNVERIFIED; never infer legitimacy
 // from a valid email format, submitted name, or selected role.
 return intake.kind==='formal'?'identity_and_legitimacy_pending':'signal_only';
}
const publicMedia = value => typeof value==='string' && (/^\/media\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.webp$/i.test(value)||['/images/avatar.webp','/images/mountains.webp','/images/dwya-social.png'].includes(value));
// Projection resolver. The production transaction MUST check the
// authoritative published snapshot under its existing account lock, not a client
// profile. Status stays private; this model never returns URLs or content bytes.
export function classifyReference(intake,published){
 if(!published||published.username!==intake.username)return 'unavailable';
 if(!intake.observedVersion||published.reportVersion!==intake.observedVersion)return 'version_unconfirmed';
 const ref=intake.reference??{kind:'whole_profile'};
 if(ref.kind==='whole_profile')return 'matched';
 if(ref.kind==='profile_text')return typeof published[ref.field]==='string'&&published[ref.field].trim().length>0&&(ref.field!=='availability'||published.available===true)?'matched':'unavailable';
 if(ref.kind==='profile_media'){
  const image=ref.field==='avatar'?published.avatar:ref.field==='banner'?published.appearance?.banner:published.seo?.image;
  return publicMedia(image)?'matched':'unavailable';
 }
 if(!Array.isArray(published.links))return 'unavailable';
 const matches=published.links.filter(x=>x&&typeof x.id==='string'&&x.id.toLowerCase()===ref.linkId);
 if(matches.length>1)return 'ambiguous';
 if(matches.length!==1||matches[0].visible!==true||!safeLinkUrl(matches[0].url))return 'unavailable';
 return ref.kind==='link'||(ref.kind==='link_icon'&&publicMedia(matches[0].customIcon))?'matched':'unavailable';
}
