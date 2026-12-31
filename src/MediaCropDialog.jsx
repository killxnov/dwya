import {useEffect,useId,useLayoutEffect,useRef,useState} from 'react';
import { Minus,Plus,RotateCcw,X } from 'lucide-react';
import {CROP_INITIAL,cropFrame,cropGeometry,panCrop,zoomCrop,outputDimensions} from './media-crop.js';
import './media-crop.css';
import {preflightImage} from './media-image-preflight.js';

const MIME=new Set(['image/jpeg','image/png','image/webp','image/avif']);
const MAX_BYTES=4*1024*1024,MAX_PIXELS=25_000_000;
const point=(event,canvas)=>{const r=canvas.getBoundingClientRect();return {x:event.clientX-r.left,y:event.clientY-r.top};};
const midpoint=(a,b)=>({x:(a.x+b.x)/2,y:(a.y+b.y)/2});
const distance=(a,b)=>Math.hypot(a.x-b.x,a.y-b.y);

export default function MediaCropDialog({file,kind,onCancel,onApply,disabled=false}){
 const title=useId(),help=useId(),dialog=useRef(null),stage=useRef(null),canvas=useRef(null),pointers=useRef(new Map()),active=useRef(true),lock=useRef(false);
 const [image,setImage]=useState(null),[size,setSize]=useState({w:0,h:0}),[state,setState]=useState(CROP_INITIAL),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const frame=size.w&&size.h?cropFrame(size.w,size.h,kind):null;
 const geometry=image&&frame?cropGeometry(image,frame,state):null;
 const isAvatar=kind==='avatar';
 useLayoutEffect(()=>{
  const node=dialog.current;if(!node)return;
  node.showModal();
  return()=>{if(node.open)node.close();};
 },[]);
 useEffect(()=>{
  active.current=true;
  let alive=true,bitmap=null,decoder=null;
  async function load(){
   try{
    if(!file||!MIME.has(file.type)||file.size<1||file.size>MAX_BYTES)throw Error('Arquivo inválido.');
    await preflightImage(file);
    if(!alive)return;
    // Browser decoder preflight where supported; the final upload is a static, freshly encoded PNG.
    if('ImageDecoder' in window&&await ImageDecoder.isTypeSupported(file.type)){
     try{
      decoder=new ImageDecoder({data:file.stream(),type:file.type,preferAnimation:true});
      await decoder.tracks.ready;
      if(decoder.tracks.selectedTrack?.animated||decoder.tracks.selectedTrack?.frameCount>1)throw Error('Use uma imagem sem animação.');
     }finally{decoder?.close();decoder=null;}
    }
    bitmap=await createImageBitmap(file,{imageOrientation:'from-image'});
    if(bitmap.width<32||bitmap.height<32||bitmap.width*bitmap.height>MAX_PIXELS)throw Error('Escolha uma imagem de pelo menos 32 × 32 pixels e até 25 megapixels.');
    if(!alive){bitmap.close();return;}
    setImage(bitmap);
    requestAnimationFrame(()=>canvas.current?.focus({preventScroll:true}));
   }catch(err){if(alive)setError(err.message?.startsWith('Use uma imagem')||err.message?.startsWith('Escolha uma imagem')?err.message:'Não foi possível abrir esta imagem. Confira o formato e tente novamente.');bitmap?.close();}
  }
  load();
  return()=>{alive=false;active.current=false;decoder?.close();bitmap?.close();pointers.current.clear();};
 },[file]);
 useLayoutEffect(()=>{
  if(!stage.current)return;
  const node=stage.current,measure=()=>{const r=node.getBoundingClientRect();setSize({w:r.width,h:r.height});};
  const observer=new ResizeObserver(measure);observer.observe(node);measure();
  return()=>observer.disconnect();
 },[]);
 useEffect(()=>{
  if(!image||!geometry||!frame||!canvas.current)return;
  const node=canvas.current,dpr=Math.min(2,window.devicePixelRatio||1);
  node.width=Math.max(1,Math.round(size.w*dpr));node.height=Math.max(1,Math.round(size.h*dpr));
  const ctx=node.getContext('2d',{alpha:false});if(!ctx)return;
  ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.fillStyle='#111113';ctx.fillRect(0,0,size.w,size.h);
  ctx.imageSmoothingEnabled=true;ctx.imageSmoothingQuality='high';
  ctx.drawImage(image,geometry.dx,geometry.dy,geometry.dw,geometry.dh);
  ctx.fillStyle='rgba(0,0,0,.60)';ctx.beginPath();ctx.rect(0,0,size.w,size.h);
  if(isAvatar){ctx.moveTo(frame.x+frame.w,frame.y+frame.h/2);ctx.arc(frame.x+frame.w/2,frame.y+frame.h/2,frame.w/2,0,Math.PI*2);ctx.closePath();}else ctx.rect(frame.x,frame.y,frame.w,frame.h);
  ctx.fill('evenodd');
  ctx.lineWidth=1.5;ctx.strokeStyle='#fff';ctx.beginPath();
  if(isAvatar){ctx.moveTo(frame.x+frame.w,frame.y+frame.h/2);ctx.arc(frame.x+frame.w/2,frame.y+frame.h/2,frame.w/2,0,Math.PI*2);ctx.closePath();}else ctx.rect(frame.x,frame.y,frame.w,frame.h);
  ctx.stroke();
  if(!isAvatar){
   // The central mobile crop on the responsive profile is narrower than the desktop banner.
   const mobileW=frame.h*390/570,left=frame.x+(frame.w-mobileW)/2,right=left+mobileW;
   ctx.strokeStyle='rgba(255,255,255,.72)';ctx.lineWidth=1;ctx.setLineDash([5,5]);ctx.beginPath();
   ctx.moveTo(left,frame.y);ctx.lineTo(left,frame.y+frame.h);ctx.moveTo(right,frame.y);ctx.lineTo(right,frame.y+frame.h);ctx.stroke();ctx.setLineDash([]);
  }
 },[image,state,size,kind]);
 function zoom(factor,x,y,dx=0,dy=0){
  if(!image||!frame||busy||disabled)return;
  setState(old=>zoomCrop(image,frame,old,factor,x??(frame.x+frame.w/2),y??(frame.y+frame.h/2),dx,dy));
 }
 function pan(dx,dy){if(image&&frame&&!busy&&!disabled)setState(old=>panCrop(image,frame,old,dx,dy));}
 useEffect(()=>{
  const node=canvas.current;if(!node||!image||!frame)return;
  const onWheel=e=>{e.preventDefault();const p=point(e,node),delta=e.deltaY*(e.deltaMode===1?16:e.deltaMode===2?100:1);zoom(Math.exp(-delta*.002),p.x,p.y);};
  node.addEventListener('wheel',onWheel,{passive:false});return()=>node.removeEventListener('wheel',onWheel);
 },[image,size,busy,disabled]);
 function pointerDown(e){
  if(!image||busy||disabled||pointers.current.size>=2)return;
  e.currentTarget.focus({preventScroll:true});e.currentTarget.setPointerCapture(e.pointerId);
  pointers.current.set(e.pointerId,point(e,e.currentTarget));
 }
 function pointerMove(e){
  const map=pointers.current;if(!map.has(e.pointerId)||!image||busy||disabled)return;
  const old=map.get(e.pointerId),next=point(e,e.currentTarget);
  if(map.size===1){map.set(e.pointerId,next);pan(next.x-old.x,next.y-old.y);return;}
  const before=[...map.values()];map.set(e.pointerId,next);const after=[...map.values()];
  const a=midpoint(...before),b=midpoint(...after),d=distance(...before);
  if(d>2)zoom(distance(...after)/d,a.x,a.y,b.x-a.x,b.y-a.y);
 }
 function endPointer(e){pointers.current.delete(e.pointerId);if(e.currentTarget.hasPointerCapture?.(e.pointerId))e.currentTarget.releasePointerCapture(e.pointerId);}
 function keyboard(e){
  if(!image||busy||disabled)return;
  const step=e.shiftKey?28:10,key=e.key;
  if(['ArrowLeft','ArrowRight','ArrowUp','ArrowDown','+','=','-','_','Home'].includes(key))e.preventDefault();
  if(key==='ArrowLeft')pan(-step,0);if(key==='ArrowRight')pan(step,0);if(key==='ArrowUp')pan(0,-step);if(key==='ArrowDown')pan(0,step);
  if(key==='+'||key==='=')zoom(1.15);if(key==='-'||key==='_')zoom(1/1.15);if(key==='Home')setState(CROP_INITIAL);
 }
 async function apply(){
  if(!image||!frame||!geometry||disabled||lock.current)return;
  lock.current=true;setBusy(true);setError('');
  try{
   const {width,height}=outputDimensions(kind,geometry);
   if(width<32||height<24)throw Error('O recorte é muito pequeno. Afaste a imagem ou escolha um arquivo maior.');
   const output=document.createElement('canvas');output.width=width;output.height=height;
   const ctx=output.getContext('2d');if(!ctx)throw Error('Não foi possível preparar a imagem.');
   ctx.imageSmoothingEnabled=true;ctx.imageSmoothingQuality='high';
   ctx.drawImage(image,geometry.sx,geometry.sy,geometry.sw,geometry.sh,0,0,width,height);
   const blob=await new Promise(resolve=>output.toBlob(resolve,'image/png'));output.width=0;output.height=0;
   if(!blob||blob.size<1||blob.size>MAX_BYTES||blob.type!=='image/png')throw Error('Não foi possível gerar um recorte de até 4 MB.');
   if(!active.current)return;
   const result=await onApply(new File([blob],kind==='avatar'?'avatar-crop.png':'banner-crop.png',{type:'image/png'}));
   if(!result&&active.current)setError('Não foi possível enviar o recorte. Confira a sessão e tente novamente.');
  }catch(err){if(active.current)setError(err.message||'Não foi possível aplicar o recorte.');}
  finally{lock.current=false;if(active.current)setBusy(false);}
 }
 function cancel(){if(!lock.current)onCancel();}
 return <dialog className="media-crop-dialog" ref={dialog} aria-labelledby={title} aria-describedby={help} onCancel={e=>{e.preventDefault();cancel();}}>
  <header className="media-crop-heading"><div><h2 id={title}>{isAvatar?'Ajustar foto de perfil':'Ajustar banner'}</h2><p id={help}>Arraste a imagem para posicionar. Use + e −, roda do mouse ou dois dedos para aproximar.</p></div><button className="media-crop-icon" type="button" aria-label="Fechar recorte" disabled={busy} onClick={cancel}><X size={20}/></button></header>
  <div ref={stage} className="media-crop-stage" data-kind={kind}>
   <canvas ref={canvas} tabIndex={0} aria-label={isAvatar?'Recorte circular da foto. Use as setas para mover e mais ou menos para zoom.':'Recorte retangular do banner. Use as setas para mover e mais ou menos para zoom.'} onKeyDown={keyboard} onPointerDown={pointerDown} onPointerMove={pointerMove} onPointerUp={endPointer} onPointerCancel={endPointer} onLostPointerCapture={e=>pointers.current.delete(e.pointerId)}/>
   {!image&&<span className="media-crop-loading" role="status">{error?'Imagem indisponível.':'Preparando imagem.'}</span>}
  </div>
  {!isAvatar&&image&&<p className="media-crop-caption">As linhas tracejadas indicam a região central em telas estreitas. Mantenha o elemento principal entre elas.</p>}
  <div className="media-crop-controls" aria-label="Zoom da imagem">
   <button className="media-crop-icon" type="button" aria-label="Diminuir zoom" disabled={!image||busy||disabled||state.zoom<=1} onClick={()=>zoom(1/1.15)}><Minus size={18}/></button>
   <output aria-live="polite">{Math.round(state.zoom*100)}%</output>
   <button className="media-crop-icon" type="button" aria-label="Aumentar zoom" disabled={!image||busy||disabled||state.zoom>=4} onClick={()=>zoom(1.15)}><Plus size={18}/></button>
   <button className="media-crop-reset" type="button" disabled={!image||busy||disabled} onClick={()=>setState(CROP_INITIAL)}><RotateCcw size={15}/>Redefinir</button>
  </div>
  {error&&<p className="media-crop-error" role="alert">{error}</p>}
  <footer className="media-crop-actions"><button type="button" className="secondary-button" disabled={busy} onClick={cancel}>Cancelar</button><button type="button" className="primary-button" disabled={!image||!geometry||busy||disabled} onClick={apply}>{busy?'Aplicando.':'Aplicar'}</button></footer>
 </dialog>;
}
