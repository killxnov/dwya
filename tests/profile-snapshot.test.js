import test from 'node:test';
import assert from 'node:assert/strict';
import { snapshotProfile } from '../src/profile-snapshot.js';

const fixture = {name:'Lia',appearance:{blur:12,glass:24},links:[{id:'one',visible:true},{id:'two',visible:false}]};

test('editor snapshot detects edits and returns to clean when content is restored',()=>{
 const edited=structuredClone(fixture);
 edited.name='Outro nome';
 assert.notEqual(snapshotProfile(edited),snapshotProfile(fixture));
 edited.name=fixture.name;
 edited.appearance={glass:24,blur:12};
 assert.equal(snapshotProfile(edited),snapshotProfile(fixture));
});

test('editor snapshot respects link order and visibility',()=>{
 const edited=structuredClone(fixture);
 edited.links.reverse();
 assert.notEqual(snapshotProfile(edited),snapshotProfile(fixture));
 edited.links.reverse();
 edited.links[0].visible=false;
 assert.notEqual(snapshotProfile(edited),snapshotProfile(fixture));
 edited.links[0].visible=true;
 assert.equal(snapshotProfile(edited),snapshotProfile(fixture));
});

test('reselecting the current finish is unchanged even when it used a legacy default',()=>{
 const original={...fixture,appearance:{...fixture.appearance,liquidGlass:true}};
 const fresh=structuredClone(original);
 fresh.appearance.buttonFinish='metal';
 assert.notEqual(snapshotProfile(fresh),snapshotProfile(original));
 fresh.appearance.buttonFinish='glass';
 assert.equal(snapshotProfile(fresh),snapshotProfile(original));
});