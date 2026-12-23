import { test } from 'node:test';
import assert from 'node:assert/strict';
import { initialProfile, existingUsernameSchema, profileWriteSchema, usernameSchema } from '../server/schema.js';
import { usernameError } from '../src/username-rules.js';

test('new usernames use only ASCII letters, digits, underscores and dots', () => {
  for (const input of ['A', '9', '_', '_Dan', '.Dan', 'Dan_02.silva', 'a'.repeat(14)]) {
    assert.equal(usernameError(input), '');
    assert.equal(usernameSchema.parse(input), input.toLowerCase());
    assert.equal(profileWriteSchema().safeParse({...initialProfile,username:input}).success, true);
  }
  for (const input of ['Dan-Silva', 'João', 'Kai', 'dan silva', 'dan@site', 'dan+01', '%2e', '🙂', '.', '..', 'index.html', 'favicon.svg', 'robots.txt', 'SITEMAP.XML', 'login', 'A'.repeat(15)]) {
    assert.ok(usernameError(input), input);
    assert.equal(usernameSchema.safeParse(input).success, false, input);
    assert.equal(profileWriteSchema().safeParse({...initialProfile,username:input}).success, false, input);
  }
});

test('legacy usernames stay readable and can be kept but not newly assigned', () => {
  for (const name of ['perfil-demo', 'a'.repeat(15)]) {
    const fixture={...initialProfile,username:name};
    assert.equal(existingUsernameSchema.parse(name),name);
    assert.equal(profileWriteSchema(name).parse(fixture).username,name);
    assert.equal(profileWriteSchema('other').safeParse(fixture).success,false);
    assert.equal(usernameSchema.safeParse(name).success,false);
  }
});
