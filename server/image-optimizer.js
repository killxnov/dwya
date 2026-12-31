import sharp from 'sharp';

const KINDS = Object.freeze({
  icon:{max:128,target:24*1024,quality:82,minQuality:72,widths:[]},
  avatar:{max:384,target:48*1024,quality:80,minQuality:68,widths:[192,256]},
  banner:{max:1920,target:160*1024,quality:80,minQuality:66,widths:[640,1024]},
  seo:{max:1920,target:200*1024,quality:82,minQuality:72,widths:[]}
});
const FORMATS = new Set(['jpeg','png','webp','heif','avif']);
const MAX_BYTES=4*1024*1024;
const boundedOptions={limitInputPixels:25_000_000,animated:false};

// Decode once, auto-orient and resize before encoding. Raw pixels do not carry EXIF,
// XMP, ICC or original container metadata. Each encode is bounded by dimensions/time.
export async function optimizeUploadedImage(buffer,kind,{variants=false}={}){
  if(!Buffer.isBuffer(buffer)||buffer.length<1||buffer.length>MAX_BYTES||!Object.hasOwn(KINDS,kind))throw new Error('Invalid image');
  const policy=KINDS[kind];
  const input=sharp(buffer,boundedOptions).timeout({seconds:5});
  const meta=await input.metadata();
  if(!FORMATS.has(meta.format)||(meta.pages||1)>1)throw new Error('Invalid image');
  const {data,info}=await input.rotate().resize(policy.max,policy.max,{fit:'inside',withoutEnlargement:true}).toColourspace('srgb').raw().toBuffer({resolveWithObject:true});
  const image=()=>sharp(data,{raw:{width:info.width,height:info.height,channels:info.channels}}).timeout({seconds:3});
  const encode=async(width,quality)=>{
    const out=await image().resize({width,withoutEnlargement:true}).webp({quality,effort:4}).toBuffer({resolveWithObject:true});
    if(out.data.length<1||out.data.length>MAX_BYTES||out.info.width>width)throw new Error('Invalid encoded image');
    return {bytes:out.data,width:out.info.width,height:out.info.height};
  };
  let original=await encode(info.width,policy.quality);
  // A soft target, not a promise: noisy photographs must not be degraded below
  // the quality floor. Do not upscale tiny source images.
  if(original.bytes.length>policy.target){
    const compressed=await encode(info.width,policy.minQuality);
    if(compressed.bytes.length<original.bytes.length)original=compressed;
  }
  const alternatives=[];
  if(variants){
    for(const width of policy.widths){
      if(width>=original.width)continue;
      const part=await encode(width,policy.minQuality);
      if(part.bytes.length<original.bytes.length)alternatives.push(part);
    }
  }
  return {original,alternatives};
}
