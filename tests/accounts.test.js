import { test } from 'node:test';
import assert from 'node:assert/strict';
import { accountDraft, parseConfirmation, parseSignup, parseRecoveryReset, isAllowedPassword } from '../server/accounts.js';

test('registration normalizes the username and email but leaves the password intact',()=>{
 const password=' a long test password ';
 const result=parseSignup({ageBand:'adult',username:'  My.User  ',email:' USER@EXAMPLE.TEST ',password});
 assert.deepEqual(result.data,{username:'my.user',email:'user@example.test',password,ageBand:'adult'});
 for(const username of ['login','signin','logout','signup','name with spaces']) {
  assert.equal(parseSignup({ageBand:'adult',username,email:'user@example.test',password}).success,false);
 }
 assert.equal(parseSignup({ageBand:'adult',username:'newuser',email:'user@example.test',password:'short'}).success,false);
});

test('signup accepts 1–14 username characters and strong passwords of at least 15 characters',()=>{
 const email='user@example.test';
 for(const username of ['a','a2','a2b','a'.repeat(14)]) {
  assert.equal(parseSignup({ageBand:'adult',username,email,password:'aB3!eF7? more secure'}).success,true);
 }
 for(const username of ['', 'a'.repeat(15)]) {
  assert.equal(parseSignup({ageBand:'adult',username,email,password:'aB3!eF7? more secure'}).success,false);
 }
 assert.equal(parseSignup({ageBand:'adult',username:'a',email,password:'aB3!eF7? short'}).success,false);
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
 for(const password of ['123456789012345','aaaaaaaaaaaaaaaaaaa','passwordpassword'])assert.equal(parseSignup({ageBand:'adult',username:'safe',email,password}).success,false);
 assert.equal(parseSignup({ageBand:'adult',username:'safe',email,password:'a sufficiently long unique phrase'}).success,true);
});

test('new passwords preserve 64-character ASCII/Unicode and reject over 72 UTF-8 bytes without truncation',()=>{
 const ascii64='FixtureA'+'xY'.repeat(28);const unicode64='FixtureA'+'xY'.repeat(27)+'éΩ';const ascii72='FixtureA'+'xY'.repeat(32);const unicode73='FixtureA'+'xY'.repeat(31)+'xé';
 assert.equal([...ascii64].length,64);assert.equal([...unicode64].length,64);assert.equal(Buffer.byteLength(ascii72),72);assert.equal(Buffer.byteLength(unicode73),73);
 for(const password of [ascii64,unicode64,ascii72]){const result=parseSignup({ageBand:'adult',username:'fixtureuser',email:'fixture@example.test',password});assert.equal(result.success,true);assert.equal(result.data.password,password);assert.equal(parseRecoveryReset({email:'fixture@example.test',code:'012345',password}).data.password,password);}
 assert.equal(isAllowedPassword(unicode73),false);assert.equal(parseRecoveryReset({email:'fixture@example.test',code:'012345',password:unicode73}).success,false);
});

test('age band must be selected explicitly and accepts only four bounded declarations',()=>{
 const base={username:'fixture',email:'fixture@example.test',password:'a unique synthetic long phrase'};
 assert.equal(parseSignup(base).success,false);
 for(const ageBand of ['under16','age16','age17','adult'])assert.equal(parseSignup({...base,ageBand}).data.ageBand,ageBand);
 for(const ageBand of ['unknown','18',18,null,'verified-adult'])assert.equal(parseSignup({...base,ageBand}).success,false);
 assert.equal(parseSignup({...base,ageBand:'adult',verified:true}).success,false);
});
