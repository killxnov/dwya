import { useEffect, useRef } from 'react';
import {useMotionPreference} from './motion-preference.js';
export default function Particles({settings}) {
 const ref=useRef(null),{reduced:reducedPreference}=useMotionPreference();
 useEffect(()=>{
  if(settings.effect==='none'||reducedPreference)return;
  const canvas=ref.current,ctx=canvas.getContext('2d'),reduced=matchMedia('(prefers-reduced-motion: reduce)');
  let frame,width=0,height=0,pixelRatio=0,points=[],last=0,intersecting=true,orb=null,orbRgb=null;
   if(!ctx)return;
   const clamp=(value,min,max)=>Number.isFinite(value)?Math.min(max,Math.max(min,value)):min;
   const intensity=clamp(settings.intensity,1,100),speedSetting=clamp(settings.speed,1,100),size=clamp(settings.size,1,100),opacitySetting=clamp(settings.opacity,1,100);
  const resize=()=>{const box=canvas.getBoundingClientRect();const nextWidth=box.width,nextHeight=box.height;if(!nextWidth||!nextHeight)return;const budget=settings.effect==='orbs'?900000:2000000;const dpr=Math.min(devicePixelRatio||1,1.5,Math.sqrt(budget/(nextWidth*nextHeight)));if(width===nextWidth&&height===nextHeight&&pixelRatio===dpr)return;width=nextWidth;height=nextHeight;pixelRatio=dpr;canvas.width=Math.round(width*dpr);canvas.height=Math.round(height*dpr);ctx.setTransform(dpr,0,0,dpr,0,0);const density=settings.effect==='orbs'?.35:settings.effect==='rain'?2.4:1.1;const count=Math.max(3,Math.round(intensity*density*(width<600?.65:1)));points=Array.from({length:count},()=>({x:Math.random()*width,y:Math.random()*height,r:.5+Math.random(),phase:Math.random()*Math.PI*2,v:.6+Math.random()}));};
  const getOrb=rgb=>{if(orb&&orbRgb===rgb)return orb;const sprite=document.createElement('canvas');sprite.width=sprite.height=128;const c=sprite.getContext('2d');if(!c)return null;const g=c.createRadialGradient(64,64,0,64,64,64);const opacity=opacitySetting/100;g.addColorStop(0,'rgba('+rgb+','+opacity*.85+')');g.addColorStop(.35,'rgba('+rgb+','+opacity*.5+')');g.addColorStop(1,'rgba('+rgb+',0)');c.fillStyle=g;c.fillRect(0,0,128,128);orb=sprite;orbRgb=rgb;return orb;};
  const draw=time=>{const dt=Math.min((time-last)/1000,.04)||.016;last=time;ctx.clearRect(0,0,width,height);const speed=.25+speedSetting/35,opacity=opacitySetting/100;const light=canvas.closest('[data-theme]')?.dataset.theme==='light';const rgb=light?'45,45,45':'255,255,255';
   for(const p of points){const radius=settings.effect==='orbs'?(14+size*.8)*p.r:(.7+size*.045)*p.r;
    if(settings.effect==='orbs'){p.x+=Math.sin(time/4300+p.phase)*10*speed*dt;p.y+=Math.cos(time/5700+p.phase)*8*speed*dt;const sprite=getOrb(rgb);if(sprite)ctx.drawImage(sprite,p.x-radius,p.y-radius,radius*2,radius*2);}
    else if(settings.effect==='snow'){p.y+=22*p.v*speed*dt;p.x+=Math.sin(time/1800+p.phase)*12*dt;ctx.fillStyle=`rgba(${rgb},${opacity*p.r*.8})`;ctx.beginPath();ctx.arc(p.x,p.y,radius,0,Math.PI*2);ctx.fill();}
    else{p.y+=260*p.v*speed*dt;p.x-=42*speed*dt;ctx.strokeStyle=`rgba(${rgb},${opacity*.7})`;ctx.lineWidth=.5+size/90;ctx.beginPath();ctx.moveTo(p.x,p.y);ctx.lineTo(p.x-3,p.y+7+size*.25);ctx.stroke();}
    const margin=radius+25;if(p.y>height+margin)p.y=-margin;if(p.y<-margin)p.y=height+margin;if(p.x<-margin)p.x=width+margin;if(p.x>width+margin)p.x=-margin;
   }frame=requestAnimationFrame(draw);
  };
  const resume=()=>{cancelAnimationFrame(frame);ctx.clearRect(0,0,width,height);if(intersecting&&!document.hidden&&!reduced.matches){last=performance.now();frame=requestAnimationFrame(draw);}};
  resize();resume();const observer=new ResizeObserver(resize);observer.observe(canvas);const intersection=typeof IntersectionObserver==="function"?new IntersectionObserver(([entry])=>{intersecting=entry.isIntersecting;resume();}):null;intersection?.observe(canvas);document.addEventListener('visibilitychange',resume);reduced.addEventListener('change',resume);
  return()=>{cancelAnimationFrame(frame);observer.disconnect();intersection?.disconnect();document.removeEventListener('visibilitychange',resume);reduced.removeEventListener('change',resume);ctx.clearRect(0,0,width,height);};
 },[settings,reducedPreference]);
 return <canvas ref={ref} className="particles" aria-hidden="true"/>;
}
