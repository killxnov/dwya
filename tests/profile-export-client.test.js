import test from 'node:test';
import assert from 'node:assert/strict';
import { ownExportJson } from '../src/profile-export-client.js';
const fixture={ok:true,version:1,account:{email:'sample@example.test'},profile:{name:'Synthetic',links:[{url:'https://example.test',visible:true}],appearance:{effect:'none'}},publishedProfile:null,profileDates:{},mediaIncluded:false};
test('own-data download accepts only the versioned own-account projection',()=>{const data=JSON.parse(ownExportJson(fixture));assert.equal(data.account.email,'sample@example.test');assert.equal(data.mediaIncluded,false);assert.equal(data.ok,undefined);});
test('own-data export rejects unexpected top-level and nested secrets, wrong format and media',()=>{for(const input of [{...fixture,token:'sentinel'},{...fixture,account:{token:'sentinel'}},{...fixture,profile:{name:'Synthetic',links:[{token:'sentinel'}]}},{...fixture,mediaIncluded:true},{...fixture,version:2}])assert.throws(()=>ownExportJson(input));});
