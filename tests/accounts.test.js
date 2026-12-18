import { test } from 'node:test';
import assert from 'node:assert/strict';
import { accountDraft, parseConfirmation, parseSignup } from '../server/accounts.js';

test('registration normalizes the username and email but leaves the password intact',()=>{
 const password=' a long test password ';
 const result=parseSignup({username:'  My.User  ',email:' USER@EXAMPLE.TEST ',password});
 assert.deepEqual(result.data,{username:'my.user',email:'user@example.test',password});
 for(const username of ['login','signin','logout','signup','name with spaces']) {
  assert.equal(parseSignup({username,email:'user@example.test',password}).success,false);
 }
 assert.equal(parseSignup({username:'newuser',email:'user@example.test',password:'short'}).success,false);
});

test('signup accepts 1–14 username characters and passwords of at least 8 characters',()=>{
 const email='user@example.test';
 for(const username of ['a','a2','a2b','a'.repeat(14)]) {
  assert.equal(parseSignup({username,email,password:'aB3!eF7?'}).success,true);
 }
 for(const username of ['', 'a'.repeat(15)]) {
  assert.equal(parseSignup({username,email,password:'aB3!eF7?'}).success,false);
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
