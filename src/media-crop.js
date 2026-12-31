// Local image crop geometry. Pixel bounds are derived from the same visible frame.
export const CROP_ASPECT={avatar:1,banner:1440/610};
export const CROP_INITIAL={zoom:1,x:0,y:0};
const clamp=(n,min,max)=>Math.max(min,Math.min(max,n));
export function cropFrame(width,height,kind){
 const ratio=CROP_ASPECT[kind]??1;
 const availableWidth=width*(kind==='avatar' ? .80 : .92),availableHeight=height*.82;
 const w=Math.min(availableWidth,availableHeight*ratio),h=w/ratio;
 return {x:(width-w)/2,y:(height-h)/2,w,h};
}
export function cropGeometry(image,frame,state){
 const iw=image.width,ih=image.height;
 const zoom=clamp(Number.isFinite(state.zoom)?state.zoom:1,1,4);
 const scale=Math.max(frame.w/iw,frame.h/ih)*zoom;
 const dw=iw*scale,dh=ih*scale;
 const ox=clamp((Number.isFinite(state.x)?state.x:0)*frame.w,-Math.max(0,(dw-frame.w)/2),Math.max(0,(dw-frame.w)/2));
 const oy=clamp((Number.isFinite(state.y)?state.y:0)*frame.h,-Math.max(0,(dh-frame.h)/2),Math.max(0,(dh-frame.h)/2));
 const dx=frame.x+(frame.w-dw)/2+ox,dy=frame.y+(frame.h-dh)/2+oy;
 return {zoom,scale,dw,dh,dx,dy,ox,oy,x:ox/frame.w,y:oy/frame.h,
  sx:clamp((frame.x-dx)/scale,0,Math.max(0,iw-frame.w/scale)),
  sy:clamp((frame.y-dy)/scale,0,Math.max(0,ih-frame.h/scale)),
  sw:Math.min(iw,frame.w/scale),sh:Math.min(ih,frame.h/scale)};
}
export function panCrop(image,frame,state,deltaX,deltaY){
 const g=cropGeometry(image,frame,state);
 const n=cropGeometry(image,frame,{zoom:g.zoom,x:(g.ox+deltaX)/frame.w,y:(g.oy+deltaY)/frame.h});
 return {zoom:n.zoom,x:n.x,y:n.y};
}
export function zoomCrop(image,frame,state,factor,anchorX,anchorY,moveX=0,moveY=0){
 const g=cropGeometry(image,frame,state),zoom=clamp(g.zoom*factor,1,4),ratio=zoom/g.zoom;
 const ax=anchorX-(frame.x+frame.w/2),ay=anchorY-(frame.y+frame.h/2);
 const n=cropGeometry(image,frame,{zoom,x:(ax-(ax-g.ox)*ratio+moveX)/frame.w,y:(ay-(ay-g.oy)*ratio+moveY)/frame.h});
 return {zoom:n.zoom,x:n.x,y:n.y};
}
export function outputDimensions(kind,geometry){
 const ratio=CROP_ASPECT[kind]??1,max=kind==='avatar'?384:1440;
 const width=Math.floor(Math.min(max,geometry.sw,geometry.sh*ratio));
 const height=Math.round(width/ratio);
 return {width,height};
}
