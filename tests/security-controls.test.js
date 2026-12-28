import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SecurityError, quotaGuard, requestAddress, trustedRpc } from '../server/security-controls.js';
import { accountDraft } from '../server/accounts.js';
import { isSafeLink, sanitizePublishedProfile, validateOwnedImages } from '../server/schema.js';
const owner='00000000-0000-4000-8000-000000000001', other='00000000-0000-4000-8000-000000000002', image='00000000-0000-4000-8000-000000000003.webp';

test('quota trusts only Vercel forwarding or direct peer and groups IPv6',()=>{
 const req={get:()=> '198.51.100.10',socket:{remoteAddress:'::ffff:192.0.2.1'}};
 assert.equal(requestAddress(req,true),'198.51.100.10');
 assert.equal(requestAddress(req,false),'192.0.2.1');
 assert.equal(requestAddress({get:()=> '2001:db8:12:34::1234'},true),'2001:db8:12:34::/64');
 assert.equal(requestAddress({get:()=> '198.51.100.10, 192.0.2.1'},true),'unidentified');
 const key=ip=>requestAddress({get:()=>ip},true);
 assert.equal(key('::ffff:c000:201'),key('192.0.2.1'));
 assert.equal(key('::ffff:192.0.2.1'),key('192.0.2.1'));
 assert.notEqual(key('::ffff:192.0.2.2'),key('192.0.2.1'));
 assert.equal(key('2001:0db8:0012:0034:ffff::1'),key('2001:db8:12:34::2'));
 assert.notEqual(key('2001:db8:12:35::2'),key('2001:db8:12:34::2'));
 assert.equal(key('2001:0:0:0:abcd::1'),key('2001::2'));
 assert.equal(key('192.0.2.1:443'),'unidentified');
 assert.equal(key(undefined),'unidentified');
});
test('quota avoids spending global budget after rejecting per-IP or identity and hashes keys',async()=>{
 const calls=[], key=Buffer.alloc(32,7).toString('base64url');
 const quota=quotaGuard(async(_name,args)=>{calls.push(args);return calls.length!==2;},key,false);
 await assert.rejects(quota({socket:{remoteAddress:'127.0.0.1'}},'login','synthetic@example.test'),e=>e instanceof SecurityError&&e.status===429);
 assert.deepEqual(calls.map(c=>c.p_scope),['login:ip','login:identity']);
 assert(calls.every(c=>/^[a-f0-9]{64}$/.test(c.p_key)));
 assert(!JSON.stringify(calls).includes('synthetic@example.test'));
});
test('RPC failure is redacted and denies access',async()=>{
 const service=()=>({rpc:async()=>({error:{code:'59999',message:'sensitive mock failure'}})});
 await assert.rejects(trustedRpc(service,'fixture',{}),e=>e instanceof SecurityError&&e.status===503&&!e.message.includes('sensitive'));
});
test('public sanitizer upgrades legacy HTTP in output, never exposes private staged media or hidden links',()=>{
 const draft=accountDraft('sample');
 const link={id:'e39cb12d-43d9-4ca9-b4d0-e7ae4561f001',title:'Site',subtitle:'',url:'http://example.test/',icon:'globe',customIcon:'',visible:true,featured:false};
 draft.links=[link,{...link,id:'e39cb12d-43d9-4ca9-b4d0-e7ae4561f002',visible:false,url:'https://private.example.test'}];
 const published=sanitizePublishedProfile(draft,'sample');assert.equal(published.links.length,1);assert.equal(published.links[0].url,'https://example.test/');assert.equal(draft.links[0].url,'http://example.test/');
 draft.avatar='/api/profile-settings/media/'+owner+'/'+image;
 assert.equal(sanitizePublishedProfile(draft,'sample'),null);
 assert.equal(validateOwnedImages(draft,owner),true);assert.equal(validateOwnedImages(draft,other),false);
 for(const value of ['http://example.test','https://user:password@example.test','javascript:alert(1)','mailto:test@example.test?body=bad','https://example.test/\n'])assert.equal(isSafeLink(value),false);
 assert.equal(isSafeLink('https://example.test/'),true);
});
