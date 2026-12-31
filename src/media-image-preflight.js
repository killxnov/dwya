// Bounded, read-only dimension preflight before native decoding. This is not
// a substitute for the browser decoder or server-side Sharp validation.
const MAX_PIXELS=25_000_000;
const assertion=(ok)=>{if(!ok)throw Error('Escolha uma imagem válida e de até 25 megapixels.');};
const text=(b,i,n)=>String.fromCharCode(...b.subarray(i,i+n));
const dim=(w,h)=>{assertion(Number.isInteger(w)&&Number.isInteger(h)&&w>0&&h>0&&w*h<=MAX_PIXELS);return {width:w,height:h};};
export async function preflightImage(file){
 assertion(file&&Number.isInteger(file.size)&&file.size>=12&&file.size<=4*1024*1024&&typeof file.arrayBuffer==='function');
 const b=new Uint8Array(await file.arrayBuffer()),v=new DataView(b.buffer,b.byteOffset,b.byteLength),n=b.length;
 assertion(n>=12&&n<=4*1024*1024);
 if(file.type==='image/png'){
  assertion(n>=33&&b[0]===137&&text(b,1,3)==='PNG'&&b[4]===13&&b[5]===10&&b[6]===26&&b[7]===10&&v.getUint32(8)===13&&text(b,12,4)==='IHDR');
  const dimensions=dim(v.getUint32(16),v.getUint32(20));
  for(let i=8,count=0;i+12<=n&&count++<10000;){const len=v.getUint32(i),type=text(b,i+4,4);assertion(len<=n-i-12);if(type==='acTL')throw Error('Use uma imagem sem animação.');if(type==='IEND')break;i+=len+12;}
  return dimensions;
 }
 if(file.type==='image/jpeg'){
  assertion(b[0]===255&&b[1]===216);
  const sof=new Set([0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf]);
  for(let i=2,count=0;i<n&&count++<10000;){
   assertion(b[i]===255);while(i<n&&b[i]===255)i++;
   const marker=b[i++];if(marker===0xd9||marker===0xda)break;
   if(marker===0x01||marker>=0xd0&&marker<=0xd7)continue;
   assertion(i+2<=n);const len=v.getUint16(i);assertion(len>=2&&i+len<=n);
   if(sof.has(marker)){assertion(len>=8);return dim(v.getUint16(i+5),v.getUint16(i+3));}i+=len;
  }
  assertion(false);
 }
 if(file.type==='image/webp'){
  assertion(text(b,0,4)==='RIFF'&&text(b,8,4)==='WEBP'&&v.getUint32(4,true)+8<=n);
  let dimensions=null;
  for(let i=12,count=0;i+8<=n&&count++<10000;){
   const type=text(b,i,4),len=v.getUint32(i+4,true),o=i+8;assertion(len<=n-o);
   if(type==='ANIM'||type==='ANMF')throw Error('Use uma imagem sem animação.');
   if(type==='VP8X'){assertion(len>=10);if(b[o]&2)throw Error('Use uma imagem sem animação.');dimensions=dim(1+b[o+4]+256*b[o+5]+65536*b[o+6],1+b[o+7]+256*b[o+8]+65536*b[o+9]);}
   if(type==='VP8 '){assertion(len>=10&&b[o+3]===0x9d&&b[o+4]===1&&b[o+5]===0x2a);const p=dim(v.getUint16(o+6,true)&0x3fff,v.getUint16(o+8,true)&0x3fff);dimensions??=p;}
   if(type==='VP8L'){assertion(len>=5&&b[o]===0x2f);const bits=v.getUint32(o+1,true),p=dim(1+(bits&0x3fff),1+((bits>>>14)&0x3fff));dimensions??=p;}
   i=o+len+(len%2);
  }
  assertion(dimensions);return dimensions;
 }
 if(file.type==='image/avif'){
  let dimensions=null,brand=false,count=0;
  function boxes(start,end,depth){
   assertion(depth<=6);
   for(let i=start;i+8<=end;){
    assertion(++count<=10000);let len=v.getUint32(i),head=8;const type=text(b,i+4,4);
    if(len===1){assertion(i+16<=end);const big=v.getBigUint64(i+8);assertion(big<=BigInt(end-i));len=Number(big);head=16;}
    else if(len===0)len=end-i;
    assertion(len>=head&&len<=end-i);const o=i+head,limit=i+len;
    if(type==='ftyp'){assertion(limit-o>=8);for(let x=o;x+4<=limit;x+=4){if(x===o+4)continue;const name=text(b,x,4);if(name==='avis')throw Error('Use uma imagem sem animação.');if(name==='avif')brand=true;}}
    else if(type==='meta'){assertion(o+4<=limit);boxes(o+4,limit,depth+1);}
    else if(type==='iprp'||type==='ipco')boxes(o,limit,depth+1);
    else if(type==='ispe'){assertion(limit-o>=12);const p=dim(v.getUint32(o+4),v.getUint32(o+8));if(!dimensions||p.width*p.height>dimensions.width*dimensions.height)dimensions=p;}
    i=limit;
   }
  }
  boxes(0,n,0);assertion(brand&&dimensions);return dimensions;
 }
 assertion(false);
}
