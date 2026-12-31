import {test} from 'node:test';
import assert from 'node:assert/strict';
import {parseModerationIntake,initialIntakeReview,classifyReference} from '../server/moderation-intake-contract.js';
const link='11111111-1111-4111-8111-111111111111',hidden='22222222-2222-4222-8222-222222222222';
const version='33333333-3333-4333-8333-333333333333';
const published={username:'fixture',reportVersion:version,bio:'Synthetic',
 avatar:'/images/avatar.webp',appearance:{banner:'/api/profile-settings/media/private-sentinel'},
 links:[{id:link,visible:true,customIcon:'/images/avatar.webp',url:'https://fixture.invalid'},
 {id:hidden,visible:false,customIcon:'/images/avatar.webp',url:'https://private.invalid'}]};
const base={username:'fixture',kind:'signal',category:'child_safety',observedVersion:version,reference:{kind:'whole_profile'}};
const formal={...base,kind:'formal',reporterName:'Synthetic Reporter',reporterEmail:'synthetic@example.invalid',reporterRole:'representative'};
test('formal contact and legitimacy are only declared; signal cannot contain reporter identifiers',()=>{
 const parsed=parseModerationIntake(formal);
 assert.equal(parsed.success,true);
 assert.equal(initialIntakeReview(parsed.data),'identity_and_legitimacy_pending');
 assert.equal(initialIntakeReview(parseModerationIntake(base).data),'signal_only');
 for(const input of [{...formal,reporterRole:'verified'},{...formal,reporterEmail:'bad'},{...formal,reporterName:''},{...base,reporterEmail:'fixture@example.invalid'},{...formal,document:'PRIVATE'},{...formal,age:16}]){
  assert.equal(parseModerationIntake(input).success,false);
 }
});
test('strict target prototypes accept only structured local selectors; reject paths, attachments and extra evidence',()=>{
 const valid=[{kind:'whole_profile'},{kind:'profile_text',field:'bio'},{kind:'profile_media',field:'avatar'},{kind:'link',linkId:link},{kind:'link_icon',linkId:link}];
 for(const reference of valid)assert.equal(parseModerationIntake({...formal,reference}).success,true);
 const invalid=[{kind:'link',linkId:'https://evil.invalid'},{kind:'profile_media',field:'../../private'},{kind:'whole_profile',url:'https://evil.invalid'},{kind:'upload',file:'abc'},{kind:'link',linkId:link,attachment:'SECRET'},{kind:'profile_text',field:'email'}];
 for(const reference of invalid)assert.equal(parseModerationIntake({...formal,reference}).success,false);
 for(const extras of [{attachment:'PRIVATE'},{evidence:'https://evil.invalid'},{documentNumber:'PRIVATE'}])assert.equal(parseModerationIntake({...formal,...extras}).success,false);
});
test('server model matches only exact published version, public member and unambiguous identifier',()=>{
 const classify=(reference,snapshot=published,observedVersion=version)=>classifyReference(parseModerationIntake({...formal,reference,observedVersion}).data,snapshot);
 assert.equal(classify({kind:'whole_profile'}),'matched');
 assert.equal(classify({kind:'profile_text',field:'bio'}),'matched');
 assert.equal(classify({kind:'profile_media',field:'avatar'}),'matched');
 assert.equal(classify({kind:'profile_media',field:'banner'}),'unavailable');
 assert.equal(classify({kind:'link',linkId:link}),'matched');
 assert.equal(classify({kind:'link_icon',linkId:link}),'matched');
 assert.equal(classify({kind:'link',linkId:hidden}),'unavailable');
 assert.equal(classify({kind:'link',linkId:link},{...published,links:[...published.links,published.links[0]]}),'ambiguous');
 assert.equal(classify({kind:'whole_profile'},published,'44444444-4444-4444-8444-444444444444'),'version_unconfirmed');
 assert.equal(classifyReference(parseModerationIntake({...formal,observedVersion:undefined}).data,published),'version_unconfirmed');
 assert.equal(classify({kind:'whole_profile'},null),'unavailable');
});
