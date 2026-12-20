import assert from 'node:assert/strict';
import test from 'node:test';
import { initialProfile, profileSchema } from '../server/schema.js';

test('retiring icon presets does not remove existing URLs or prevent editing older profiles',()=>{
 const old=structuredClone(initialProfile);
 old.links= ['dribbble','figma','coffee'].map((icon,index)=>({...initialProfile.links[index],icon}));
 const validated=profileSchema.parse(old);
 assert.deepEqual(validated.links.map(link=>[link.id,link.url,link.icon]),old.links.map(link=>[link.id,link.url,link.icon]));
 assert.ok(initialProfile.links.every(link=>!['dribbble','figma','coffee'].includes(link.icon)));
});
