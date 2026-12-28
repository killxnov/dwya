import { useEffect, useRef, useState } from 'react';
export default function useCooldown(){
 const until=useRef(0),[seconds,setSeconds]=useState(0);
 function start(value=60){until.current=Math.max(until.current,Date.now()+Math.min(86400,Math.max(1,value))*1000);setSeconds(Math.ceil((until.current-Date.now())/1000));}
 useEffect(()=>{if(!seconds)return;const timer=setInterval(()=>setSeconds(Math.max(0,Math.ceil((until.current-Date.now())/1000))),1000);return()=>clearInterval(timer);},[Boolean(seconds)]);
 return {seconds,start,active:()=>Date.now()<until.current};
}
