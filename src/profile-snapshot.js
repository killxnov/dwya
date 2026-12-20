import { getProfileButtonFinish } from './profile-button-finish.js';

// Compare form content, not focus, accordion state or object key insertion order.
export function snapshotProfile(profile) {
 const material=profile?.appearance;
 const comparable=material?{...profile,appearance:{...material,buttonFinish:getProfileButtonFinish(material)}}:profile;
 return JSON.stringify(comparable, (_key,value)=>{
  if(value===null||typeof value!=='object'||Array.isArray(value))return value;
  return Object.fromEntries(Object.keys(value).sort().map(key=>[key,value[key]]));
 });
}
