import {useEffect,useState} from 'react';
const KEY='dwya-reduced-motion';
let fallback=false;
function readPreference(){try{return localStorage.getItem(KEY)==='1';}catch{return fallback;}}
function systemPreference(){return typeof window!=='undefined'&&window.matchMedia('(prefers-reduced-motion: reduce)').matches;}
export function useMotionPreference(){
 const [preferred,setLocal]=useState(readPreference),[system,setSystem]=useState(systemPreference);
 useEffect(()=>{
  const media=window.matchMedia('(prefers-reduced-motion: reduce)');
  const update=()=>setLocal(readPreference()),updateSystem=()=>setSystem(media.matches);
  const storage=e=>{if(e.key===KEY||e.key===null)update();};
  window.addEventListener('storage',storage);
  window.addEventListener('dwya-motion-change',update);media.addEventListener('change',updateSystem);
  update();updateSystem();
  return()=>{window.removeEventListener('storage',storage);window.removeEventListener('dwya-motion-change',update);media.removeEventListener('change',updateSystem);};
 },[]);
 function setPreferred(value){
  fallback=value===true;
  try{if(fallback)localStorage.setItem(KEY,'1');else localStorage.removeItem(KEY);}catch{}
  setLocal(fallback);window.dispatchEvent(new Event('dwya-motion-change'));
 }
 return {preferred,system,reduced:preferred||system,setPreferred};
}
