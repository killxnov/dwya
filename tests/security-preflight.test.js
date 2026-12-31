import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { PGlite } from '@electric-sql/pglite';
const preflight=readFileSync(new URL('../scripts/security-preflight.sql',import.meta.url),'utf8');
const a='11111111-1111-4111-8111-111111111111',b='22222222-2222-4222-8222-222222222222',c='33333333-3333-4333-8333-333333333333';
const obj=a+'/44444444-4444-4444-8444-444444444444.webp';
const absent=a+'/55555555-5555-4555-8555-555555555555.webp';
function profile(name,avatar=''){return {name,username:name,bio:'',role:'',location:'',available:false,availability:'',avatar,links:[],appearance:{banner:''},seo:{image:''}};}
test('pre-release SQL inventory returns counts only and detects migration blockers and legacy media risks without mutation',async t=>{
 const db=new PGlite(); t.after(()=>db.close());
 await db.exec('create schema dwya_identity; create schema storage; create table dwya_identity.accounts(owner_id uuid primary key,username text); create table profiles(owner_id uuid primary key,username text,published jsonb); create table profile_drafts(owner_id uuid primary key,draft jsonb); create table storage.objects(bucket_id text,name text,metadata jsonb);');
 await db.query('insert into dwya_identity.accounts values($1,$2),($3,$4)',[a,'alpha',b,'privacidade']);
 await db.query('insert into profiles values($1,$2,$3),($4,$5,$6)',[a,'privacidade',JSON.stringify(profile('alpha','/media/'+absent)),c,'charlie',JSON.stringify(profile('charlie'))]);
 await db.query('insert into profile_drafts values($1,$2)',[a,JSON.stringify(profile('alpha','/media/'+obj))]);
 await db.query('insert into storage.objects values($1,$2,$3),($1,$4,$5)', ['profile-images',obj,JSON.stringify({size:50}),'legacy/unknown.webp','{}']);
 const output=await db.exec(preflight);
 const value=output.flatMap(r=>r.rows??[]).find(r=>r.aggregate_preflight)?.aggregate_preflight;
 assert.ok(value);assert.equal(value.accounts_count,2);
 assert.equal(value.blocking_login_published_name_conflicts,1);assert.equal(value.blocking_published_without_identity,1);
 assert.equal(value.blocking_new_reserved_accounts,1);assert.equal(value.blocking_new_reserved_profiles,1);
 assert.equal(value.review_published_shape,1);assert.equal(value.review_missing_legacy_media,1);
 assert.equal(value.review_storage_noncanonical_paths,1);assert.equal(value.review_storage_unknown_or_large_size,1);
 assert.equal(value.review_unreferenced_legacy_objects,1);
 assert.ok(Object.values(value).every(Number.isInteger));
 assert.ok(!JSON.stringify(value).includes(a));
 assert.equal((await db.query('select count(*)::int as n from profiles')).rows[0].n,2);
 assert.equal((await db.query('select count(*)::int as n from storage.objects')).rows[0].n,2);
});
