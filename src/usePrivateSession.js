import { useEffect, useRef, useState } from 'react';
import { api, apiErrorMessage, adminMutation, readBoundSession } from './api.js';

const signalName='dwya-session-change';
export function announceSessionChange(){
 try{const channel=new BroadcastChannel(signalName);channel.postMessage('changed');channel.close();}catch{}
 // A transient presence signal only. No credentials, identity, or token in storage.
 try{localStorage.setItem(signalName,String(Date.now()));localStorage.removeItem(signalName);}catch{}
}
export function usePrivateSession({enabled=true,onInvalid,loginPath='/login'}={}){
 const [blocked,setBlocked]=useState(enabled),[ready,setReady]=useState(!enabled),[error,setError]=useState(''),[deletionPending,setDeletionPending]=useState(false);
 const invalidRef=useRef(onInvalid),retryRef=useRef(()=>{}),invalidateRef=useRef(()=>{}),identityRef=useRef(null);
 invalidRef.current=onInvalid;
 useEffect(()=>{
  if(!enabled)return;
  let alive=true,checking=false,stopped=false,last=Date.now(),controller,channel,generation=0;
  const html=document.documentElement;
  const obscure=()=>{html.dataset.privateObscured='true';setBlocked(true);};
  const reveal=()=>{delete html.dataset.privateObscured;setReady(true);setBlocked(false);setError('');};
  const invalidate=()=>{
   if(stopped)return;
   stopped=true;generation++;controller?.abort();identityRef.current=null;setReady(false);setDeletionPending(false);obscure();invalidRef.current?.();location.replace(loginPath);
  };
  const verify=async(force=false)=>{
   if(!alive||stopped||document.hidden||(!force&&(checking||Date.now()-last<30000)))return;
   const request=++generation;controller?.abort();checking=true;controller=new AbortController();obscure();setError('');
   try{
    const data=await api('/api/me',{cache:'no-store',signal:controller.signal});
    if(!alive||stopped||request!==generation)return;
    if(typeof data.csrf!=='string'||!data.csrf)throw new Error('Não foi possível verificar a sessão.');
    if(identityRef.current!==null&&identityRef.current!==data.csrf){invalidate();return;}
    identityRef.current=data.csrf;setDeletionPending(data.deletionPending===true);
    if(alive&&!stopped&&!document.hidden)reveal();
   }catch(e){
    if(!alive||stopped||request!==generation)return;
    if(e.status===401||e.status===403){invalidate();return;}
    setError(apiErrorMessage(e));
   }finally{if(request===generation){checking=false;last=Date.now();}}
  };
  retryRef.current=()=>verify(true);invalidateRef.current=invalidate;
  const hide=()=>{if(alive&&!stopped){generation++;controller?.abort();checking=false;obscure();}};
  const visibility=()=>{if(document.hidden)hide();else verify(true);};
  const pageshow=e=>{if(e.persisted){obscure();verify(true);}};
  const focus=()=>verify();
  const storage=e=>{if(e.key===signalName&&e.newValue)invalidate();};
  try{channel=new BroadcastChannel(signalName);channel.onmessage=e=>{if(e.data==='changed')invalidate();};}catch{}
  document.addEventListener('visibilitychange',visibility);
  window.addEventListener('pagehide',hide);
  window.addEventListener('pageshow',pageshow);
  window.addEventListener('focus',focus);
  window.addEventListener('storage',storage);
  const timer=setInterval(()=>verify(),120000);
  if(document.hidden)obscure();else verify(true);
  return()=>{alive=false;controller?.abort();clearInterval(timer);channel?.close();document.removeEventListener('visibilitychange',visibility);window.removeEventListener('pagehide',hide);window.removeEventListener('pageshow',pageshow);window.removeEventListener('focus',focus);window.removeEventListener('storage',storage);delete html.dataset.privateObscured;};
 },[enabled,loginPath]);
 async function bound(operation,url,options={}){
  const expectedCsrf=identityRef.current;
  try{return await operation(url,{...options,expectedCsrf});}
  catch(e){if(e.code==='SESSION_CHANGED'||e.sessionExpired)invalidateRef.current();else if(e.status===401||e.status===403)retryRef.current();throw e;}
 }
 return {blocked,ready,error,deletionPending,retry:()=>retryRef.current(),read:(url,options)=>bound(readBoundSession,url,options),mutate:(url,options)=>bound(adminMutation,url,options),
  acceptNewSession:async csrf=>{if(typeof csrf!=='string'||!csrf){invalidateRef.current();return false;}identityRef.current=csrf;await retryRef.current();return identityRef.current===csrf;}};
}
