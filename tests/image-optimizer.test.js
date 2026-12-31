import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import sharp from 'sharp';
import {optimizeUploadedImage} from '../server/image-optimizer.js';

test('bounded responsive WebP groups use actual no-upscale widths, preserve aspect and strip metadata',async()=>{
 const width=1800,height=1200;
 const raw=Buffer.alloc(width*height*3);
 for(let y=0;y<height;y++)for(let x=0;x<width;x++){
   const i=(y*width+x)*3;
   raw[i]=(x*7+y*13)%256;raw[i+1]=(x*17+y*3)%256;raw[i+2]=(x*5+y*11)%256;
 }
 const source=await sharp(raw,{raw:{width,height,channels:3}}).jpeg({quality:83}).withMetadata({exif:{IFD0:{Copyright:'synthetic fixture'}}}).toBuffer();
 const old=await sharp(source).rotate().resize({width:1920,height:1920,fit:'inside',withoutEnlargement:true}).webp({quality:84}).toBuffer();
 const output=await optimizeUploadedImage(source,'banner',{variants:true});
 assert.equal(output.original.width,width);
 assert.equal(output.original.height,height);
 assert.ok(output.original.bytes.length<=old.length);
 assert.deepEqual(output.alternatives.map(x=>x.width),[640,1024]);
 for(const img of [output.original,...output.alternatives]){
   const m=await sharp(img.bytes).metadata();
   assert.equal(m.format,'webp');assert.equal(m.width,img.width);assert.equal(m.height,img.height);
   assert.ok(!m.exif&&!m.iptc&&!m.xmp);
 }
 for(const img of output.alternatives)assert.ok(img.bytes.length<output.original.bytes.length);
 console.log('Synthetic banner byte sizes (old, new, 640, 1024):',old.length,output.original.bytes.length,...output.alternatives.map(x=>x.bytes.length));
});
test('small and alpha images remain no-upscale, icon/SEO never create variants, invalid payload fails closed',async()=>{
 const input=await sharp({create:{width:120,height:80,channels:4,background:{r:130,g:10,b:20,alpha:0.4}}}).png().toBuffer();
 const out=await optimizeUploadedImage(input,'avatar',{variants:true});
 assert.equal(out.original.width,120);assert.deepEqual(out.alternatives,[]);
 assert.equal((await sharp(out.original.bytes).metadata()).hasAlpha,true);
 for(const kind of ['icon','seo'])assert.deepEqual((await optimizeUploadedImage(input,kind,{variants:true})).alternatives,[]);
 await assert.rejects(optimizeUploadedImage(Buffer.from('<svg/>'),'banner',{variants:true}));
 await assert.rejects(optimizeUploadedImage(input,'other'));
 await assert.rejects(optimizeUploadedImage(Buffer.alloc(4*1024*1024+1),'avatar'));
});


test('sharing image sends SEO kind and consumes only the original media reservation',async()=>{
 const editor=await readFile(new URL('../src/Admin.jsx',import.meta.url),'utf8');
 // Source wiring; the browser upload itself belongs to integration testing.
 assert.match(editor,/<UploadField label="Imagem de compartilhamento" kind="seo" value=/);
 const width=1200,height=630,raw=Buffer.alloc(width*height*3);
 for(let y=0;y<height;y++)for(let x=0;x<width;x++){
  const i=(y*width+x)*3;raw[i]=(x*7+y*13)%256;raw[i+1]=(x*17+y*3)%256;raw[i+2]=(x*5+y*11)%256;
 }
 const source=await sharp(raw,{raw:{width,height,channels:3}}).jpeg({quality:83}).toBuffer();
 const seo=await optimizeUploadedImage(source,'seo',{variants:true});
 const banner=await optimizeUploadedImage(source,'banner',{variants:true});
 assert.equal(seo.original.width,width);assert.equal(seo.original.height,height);
 assert.deepEqual(seo.alternatives,[]);
 // Cloud reserves the original and all alternative objects, so accidental banner
 // policy for sharing would consume additional storage/quota (not a live API test).
 assert.equal([seo.original,...seo.alternatives].length,1);
 assert.ok([banner.original,...banner.alternatives].length>1);
});
