import test from 'node:test';import assert from 'node:assert/strict';import {adminMfaPolicy} from '../server/admin-mfa-policy.js';
const owner='11111111-1111-4111-8111-111111111111',other='22222222-2222-4222-8222-222222222222',a='33333333-3333-4333-8333-333333333333',b='44444444-4444-4444-8444-444444444444';const admins=new Set([owner]);
const parse=(raw,env={NODE_ENV:'production'})=>adminMfaPolicy({raw,siteAdminIds:admins,env});
test('strict production factor policy needs at least two owner-specific distinct IDs',()=>{
 for(const raw of ['',null,'{oops}',JSON.stringify({[owner]:[a]}),JSON.stringify({[owner]:[a,a]}),JSON.stringify({[other]:[a,b]})])assert.equal(parse(raw).approved(owner,a),false);
 const policy=parse(JSON.stringify({[owner]:[a,b]}));assert.equal(policy.approved(owner,a),true);assert.equal(policy.approved(owner,b),true);assert.equal(policy.approved(other,a),false);assert.equal(policy.approved(owner,other),false);
});
test('bootstrap is restricted to explicit disposable stack with exact loopback addresses',()=>{
 const fixture={DWYA_DISPOSABLE_STACK:'true',SITE_ADMIN_MFA_BOOTSTRAP:'true',NODE_ENV:'test',APP_ORIGIN:'http://127.0.0.1:55569',SUPABASE_URL:'http://127.0.0.1:55561'};
 assert.equal(parse(null,fixture).bootstrap,true);assert.equal(parse(null,fixture).approved(owner,a),true);
 for(const env of [{...fixture,VERCEL:'1'},{...fixture,NODE_ENV:'production'},{...fixture,APP_ORIGIN:'http://localhost:55569'},{...fixture,SUPABASE_URL:'https://example.invalid'},{...fixture,DWYA_DISPOSABLE_STACK:'false'}]){assert.equal(parse(null,env).bootstrap,false);assert.equal(parse(null,env).approved(owner,a),false);}
});