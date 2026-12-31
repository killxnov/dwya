import {test} from 'node:test';
import assert from 'node:assert/strict';
import sharp from 'sharp';
import {preflightImage} from '../src/media-image-preflight.js';
import {cropFrame,cropGeometry,panCrop,zoomCrop,outputDimensions} from '../src/media-crop.js';

test('crop preflight guards size before allocating; validates raster dimensions and rejects type mismatch',async()=>{
  let read=false;await assert.rejects(preflightImage({size:4*1024*1024+1,arrayBuffer(){read=true;}}));assert.equal(read,false);
  for(const type of ['png','jpeg','webp','avif']){
    const bytes=await sharp({create:{width:96,height:64,channels:3,background:'#ab83ca'}}).toFormat(type).toBuffer();
    const file=new File([bytes],'synthetic.'+type,{type:'image/'+type});assert.deepEqual(await preflightImage(file),{width:96,height:64});
    await assert.rejects(preflightImage(new File([bytes],'synthetic.svg',{type:'image/svg+xml'})));
  }
  const png=await sharp({create:{width:32,height:32,channels:3,background:'#fff'}}).png().toBuffer();
  png.writeUInt32BE(100000,16);png.writeUInt32BE(100000,20);
  await assert.rejects(preflightImage(new File([png],'large.png',{type:'image/png'})));
  await assert.rejects(preflightImage(new File([new Uint8Array(40)],'bad.jpg',{type:'image/jpeg'})));
});

test('crop geometry bounds extreme pan/zoom and preserves banner aspect without upscaling',()=>{
 const image={width:1200,height:900};
 for(const kind of ['avatar','banner']){
  const frame=cropFrame(390,600,kind),state={zoom:4,x:999,y:-999};
  const crop=cropGeometry(image,frame,state);
  assert.ok(crop.sx>=0&&crop.sy>=0&&crop.sx+crop.sw<=image.width+1e-8&&crop.sy+crop.sh<=image.height+1e-8);
  assert.ok(cropGeometry(image,frame,panCrop(image,frame,state,100000,-100000)).sx>=0);
  const zoom=zoomCrop(image,frame,state,999,frame.x,frame.y);assert.equal(zoom.zoom,4);
  const out=outputDimensions(kind,crop);assert.ok(out.width<=crop.sw&&out.width<=(kind==='avatar'?384:1440));
  assert.ok(Math.abs(out.height-out.width/(kind==='avatar'?1:1440/610))<=0.5);
 }
});