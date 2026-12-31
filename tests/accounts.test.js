import { test } from 'node:test';
import assert from 'node:assert/strict';
import { accountDraft, parseConfirmation, parseSignup as parseSignupRaw, parseRecoveryReset, isAllowedPassword, isAllowedAdminPassword } from '../server/accounts.js';

const parseSignup=input=>parseSignupRaw({...input,passwordConfirmation:input.password,termsAccepted:true,termsVersion:'synthetic-v1'});

test('registration normalizes the username and email but leaves the password intact',()=>{
 const password=' a long test password ';
 const result=parseSignup({username:'  My.User  ',email:' USER@EXAMPLE.TEST ',password});
 assert.deepEqual(result.data,{username:'my.user',email:'user@example.test',password,termsAccepted:true,termsVersion:'synthetic-v1'});
 for(const username of ['login','signin','logout','signup','name with spaces']) {
  assert.equal(parseSignup({username,email:'user@example.test',password}).success,false);
 }
 assert.equal(parseSignup({username:'newuser',email:'user@example.test',password:'short'}).success,false);
});

test('signup accepts 1–14 username characters and eligible passwords of at least 8 characters',()=>{
 const email='user@example.test';
 for(const username of ['a','a2','a2b','a'.repeat(14)]) {
  assert.equal(parseSignup({username,email,password:'aB3!eF7? more secure'}).success,true);
 }
 for(const username of ['', 'a'.repeat(15)]) {
  assert.equal(parseSignup({username,email,password:'aB3!eF7? more secure'}).success,false);
 }
 assert.equal(parseSignup({username:'a',email,password:'aB3!eF7'}).success,false);
});

test('new accounts start with an empty unpublished draft',()=>{
 const data=accountDraft('newuser');
 assert.equal(data.username,'newuser');
 assert.equal(data.avatar,'');
 assert.equal(data.appearance.banner,'');
 assert.deepEqual(data.links,[]);
 assert.equal(data.seo.image,'');
});

test('registration confirmation accepts the email and numeric code without persisting them',()=>{
 assert.deepEqual(parseConfirmation({email:' User@Example.Test ',code:'012345'}).data,{email:'user@example.test',code:'012345'});
 assert.equal(parseConfirmation({email:'user@example.test',code:'not-an-otp'}).success,false);
});

test('new credentials reject known weak or repetitive passwords',()=>{
 const email='new@example.test';
 for(const password of ['123456789012345','aaaaaaaaaaaaaaaaaaa','passwordpassword'])assert.equal(parseSignup({username:'safe',email,password}).success,false);
 assert.equal(parseSignup({username:'safe',email,password:'a sufficiently long unique phrase'}).success,true);
});

test('new passwords preserve 64-character ASCII/Unicode and reject over 72 UTF-8 bytes without truncation',()=>{
 const ascii64='FixtureA'+'xY'.repeat(28);const unicode64='FixtureA'+'xY'.repeat(27)+'éΩ';const ascii72='FixtureA'+'xY'.repeat(32);const unicode73='FixtureA'+'xY'.repeat(31)+'xé';
 assert.equal([...ascii64].length,64);assert.equal([...unicode64].length,64);assert.equal(Buffer.byteLength(ascii72),72);assert.equal(Buffer.byteLength(unicode73),73);
 for(const password of [ascii64,unicode64,ascii72]){const result=parseSignup({username:'fixtureuser',email:'fixture@example.test',password});assert.equal(result.success,true);assert.equal(result.data.password,password);assert.equal(parseRecoveryReset({email:'fixture@example.test',code:'012345',password}).data.password,password);}
 assert.equal(isAllowedPassword(unicode73),false);assert.equal(parseRecoveryReset({email:'fixture@example.test',code:'012345',password:unicode73}).success,false);
});
test('signup never accepts missing, false, stale-shaped terms or mismatched password confirmation',()=>{
 const input={username:'testuser',email:'fixture@example.test',password:'a long fixture password',passwordConfirmation:'a long fixture password',termsAccepted:true,termsVersion:'synthetic-v1'};
 assert.equal(parseSignupRaw(input).success,true);
 for(const raw of [{...input,termsAccepted:false},{...input,termsAccepted:undefined},{...input,termsVersion:undefined},{...input,termsVersion:'https://evil.invalid'},{...input,passwordConfirmation:'not the same'},{...input,ageBand:'adult'}])assert.equal(parseSignupRaw(raw).success,false);
});

test('general password floor 8, admin remains 15; Unicode points, exact confirmation and common values',()=>{
 const eight='Qx7!vC2z',seven=eight.slice(0,7),unicode='çZ9!λQ2x',email='fixture@example.test';
 assert.equal([...unicode].length,8);
 for(const password of [eight,unicode]){const p=parseSignup({username:'newuser',email,password});assert.equal(p.success,true);assert.equal(p.data.password,password);assert.equal(parseRecoveryReset({email,code:'012345',password}).success,true);assert.equal(isAllowedAdminPassword(password),false);}
 for(const password of [seven,'password','12345678','aaaaaaaa']){assert.equal(parseSignup({username:'newuser',email,password}).success,false);assert.equal(parseRecoveryReset({email,code:'012345',password}).success,false);}
 assert.equal(isAllowedAdminPassword('Qx7!vC2z fixture long phrase'),true);
 assert.equal(parseSignupRaw({username:'newuser',email,password:eight,passwordConfirmation:'Qx7!vC2Z',termsAccepted:true,termsVersion:'synthetic-v1'}).success,false);
});
