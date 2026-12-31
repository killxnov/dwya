import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {readPublicMediaVariants, publicImageResponsiveAttributes} from '../src/profile-media.js';
import {profileDocument} from '../server/page-shell.js';

const owner='11111111-1111-1111-1111-111111111111';
const banner='/media/'+owner+'/22222222-2222-2222-2222-222222222222.webp';
const avatar='/media/'+owner+'/33333333-3333-3333-3333-333333333333.webp';
const other='/media/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/44444444-4444-4444-4444-444444444444.webp';
const profile={name:'Fixture',username:'fixture',avatar,appearance:{banner},links:[],seo:{description:'Fixture'}};
const mapped={
  [banner]:[{url:banner,width:1920},{url:banner+'?w=640',width:640},{url:banner+'?w=1024',width:1024}],
  [avatar]:[{url:avatar+'?w=192',width:192},{url:avatar,width:384}],
};

test('responsive attributes require attested mapping and retain original at maximum width',()=>{
  assert.deepEqual(publicImageResponsiveAttributes(profile,mapped,banner,'banner'),{
    srcSet:banner+'?w=640 640w, '+banner+'?w=1024 1024w, '+banner+' 1920w',sizes:'100vw',
  });
  assert.deepEqual(publicImageResponsiveAttributes(profile,mapped,avatar,'avatar'),{
    srcSet:avatar+'?w=192 192w, '+avatar+' 384w',sizes:'100px',
  });
  assert.deepEqual(publicImageResponsiveAttributes(profile,{},banner,'banner'),{});
  assert.deepEqual(publicImageResponsiveAttributes(profile,mapped,banner,'avatar'),{});
  assert.deepEqual(publicImageResponsiveAttributes(profile,mapped,banner,'other'),{});
});

test('reject arbitrary URL, direct child, foreign owner, malformed query, duplicate and unverified descriptors',()=>{
  const invalid=[
    {url:other+'?w=640',width:640},
    {url:avatar+'?w=640',width:640},
    {url:banner+'?w=1024',width:640},
    {url:banner+'?w=0640',width:640},
    {url:banner+'?w=640&other=1',width:640},
    {url:banner+'?w=512',width:512},
    {url:banner+'?w=640#" onerror="alert(1)',width:640},
    {url:'https://evil.example/img',width:640},
    {url:banner+'?w=640',width:'640'},
    {url:banner,width:1920},
  ];
  for(const entry of invalid) {
    assert.deepEqual(publicImageResponsiveAttributes(profile,{[banner]:[entry,{url:banner,width:1920}]},banner,'banner'),{});
  }
  assert.deepEqual(publicImageResponsiveAttributes(profile,{[banner]:[{url:banner,width:640},{url:banner+'?w=1024',width:1024}]},banner,'banner'),{});
  assert.deepEqual(publicImageResponsiveAttributes(profile,{[banner]:[{url:banner+'?w=640',width:640},{url:banner+'?w=1024',width:1024}]},banner,'banner'),{});
});

test('only exact public avatar and banner accepted, no inherited keys or private media',()=>{
  const spoofed=Object.create(mapped);
  assert.equal(Object.keys(readPublicMediaVariants(profile,spoofed)).length,0);
  const raw={...mapped,[other]:[{url:other+'?w=640',width:640},{url:other,width:1920}]};
  assert.deepEqual(Object.keys(readPublicMediaVariants(profile,raw)).sort(),[avatar,banner].sort());
  const privateBanner=banner.replace('/media/','/api/profile-settings/media/');
  assert.equal(Object.keys(readPublicMediaVariants({appearance:{banner:privateBanner}},{
    [privateBanner]:[{url:privateBanner+'?w=640',width:640},{url:privateBanner,width:1920}],
  })).length,0);
});

test('SSR renders exactly the same verified source candidates; legacy and hostile inputs never emit srcset',async()=>{
  const html=await readFile('index.html','utf8');
  const page=profileDocument(html,profile,'fixture','https://www.dwya.lat',mapped);
  for(const [kind,base] of [['banner',banner],['avatar',avatar]]) {
    const expected=publicImageResponsiveAttributes(profile,mapped,base,kind);
    assert.ok(page.includes('src="'+base+'" srcset="'+expected.srcSet+'" sizes="'+expected.sizes+'"'));
  }
  assert.doesNotMatch(profileDocument(html,profile,'fixture','https://www.dwya.lat'),/srcset=/);
  // No client-editable field can enable variants.
  assert.doesNotMatch(profileDocument(html,{...profile,mediaVariants:mapped},'fixture','https://www.dwya.lat'),/srcset=/);
  const hostile={ [banner]:[{url:banner+'?w=640" onload="alert(1)',width:640},{url:banner,width:1920}]};
  assert.doesNotMatch(profileDocument(html,profile,'fixture','https://www.dwya.lat',hostile),/srcset=|onload=/);
});
