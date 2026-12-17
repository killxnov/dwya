import { useEffect, useRef } from 'react';
export default function Particles({settings}) {
 const ref=useRef(null);
 useEffect(()=>{
  const canvas=ref.current,ctx=canvas.getContext('2d'),reduced=matchMedia('(prefers-reduced-motion: reduce)');
  let frame,width=0,height=0,points=[],last=0;
  const resize=()=>{const box=canvas.getBoundingClientRect();width=box.width;height=box.height;const dpr=Math.min(devicePixelRatio||1,1.5);canvas.width=width*dpr;canvas.height=height*dpr;ctx.setTransform(dpr,0,0,dpr,0,0);const density=settings.effect==='orbs'?.35:settings.effect==='rain'?2.4:1.1;const count=Math.max(3,Math.round(settings.intensity*density*(width<600?.65:1)));points=Array.from({length:count},()=>({x:Math.random()*width,y:Math.random()*height,r:.5+Math.random(),phase:Math.random()*Math.PI*2,v:.6+Math.random()}));};
  const draw=time=>{const dt=Math.min((time-last)/1000,.04)||.016;last=time;ctx.clearRect(0,0,width,height);const speed=.25+settings.speed/35,opacity=settings.opacity/100;const light=canvas.closest('[data-theme]')?.dataset.theme==='light';const rgb=light?'45,45,45':'255,255,255';
   for(const p of points){const radius=settings.effect==='orbs'?(14+settings.size*.8)*p.r:(.7+settings.size*.045)*p.r;
    if(settings.effect==='orbs'){p.x+=Math.sin(time/4300+p.phase)*10*speed*dt;p.y+=Math.cos(time/5700+p.phase)*8*speed*dt;const g=ctx.createRadialGradient(p.x,p.y,0,p.x,p.y,radius);g.addColorStop(0,`rgba(${rgb},${opacity*.85})`);g.addColorStop(.35,`rgba(${rgb},${opacity*.5})`);g.addColorStop(1,`rgba(${rgb},0)`);ctx.fillStyle=g;ctx.beginPath();ctx.arc(p.x,p.y,radius,0,Math.PI*2);ctx.fill();}
    else if(settings.effect==='snow'){p.y+=22*p.v*speed*dt;p.x+=Math.sin(time/1800+p.phase)*12*dt;ctx.fillStyle=`rgba(${rgb},${opacity*p.r*.8})`;ctx.beginPath();ctx.arc(p.x,p.y,radius,0,Math.PI*2);ctx.fill();}
    else{p.y+=260*p.v*speed*dt;p.x-=42*speed*dt;ctx.strokeStyle=`rgba(${rgb},${opacity*.7})`;ctx.lineWidth=.5+settings.size/90;ctx.beginPath();ctx.moveTo(p.x,p.y);ctx.lineTo(p.x-3,p.y+7+settings.size*.25);ctx.stroke();}
    const margin=radius+25;if(p.y>height+margin)p.y=-margin;if(p.y<-margin)p.y=height+margin;if(p.x<-margin)p.x=width+margin;if(p.x>width+margin)p.x=-margin;
   }frame=requestAnimationFrame(draw);
  };
  const resume=()=>{cancelAnimationFrame(frame);ctx.clearRect(0,0,width,height);if(!document.hidden&&!reduced.matches&&settings.effect!=='none'){last=performance.now();frame=requestAnimationFrame(draw);}};
  resize();resume();const observer=new ResizeObserver(resize);observer.observe(canvas);document.addEventListener('visibilitychange',resume);reduced.addEventListener('change',resume);
  return()=>{cancelAnimationFrame(frame);observer.disconnect();document.removeEventListener('visibilitychange',resume);reduced.removeEventListener('change',resume);ctx.clearRect(0,0,width,height);};
 },[settings]);
 return <canvas ref={ref} className="particles" aria-hidden="true"/>;
}
