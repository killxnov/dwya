import { useEffect, useState } from 'react';
import { ArrowLeft, ArrowUp, Eye, EyeOff, Loader2, ShieldCheck } from 'lucide-react';
import { api } from './api';

export default function Login(){
 const params=new URLSearchParams(location.search);
 const destination=params.get('next')==='admin'?'/admin':'/perfil';
 const [checking,setChecking]=useState(true),[showPassword,setShowPassword]=useState(false),[registration,setRegistration]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 useEffect(()=>{
  let active=true;
  api('/api/auth/options').then(d=>{if(active)setRegistration(d.registration===true);}).catch(()=>{});
  api('/api/me',{cache:'no-store'}).then(()=>{if(active)location.replace(destination);}).catch(()=>{if(active)setChecking(false);});
  return ()=>{active=false;};
 },[destination]);
 async function login(event){
  event.preventDefault();
  if(busy)return;
  setBusy(true);setError('');
  const form=event.currentTarget;
  const fields=new FormData(form);
  try{
   await api('/api/login',{method:'POST',body:JSON.stringify({identifier:fields.get('identifier'),password:fields.get('password')})});
   form.reset();location.replace(destination);
  }catch(err){setError(err.message);setBusy(false);}
 }
 if(checking)return <div className="loading-screen"><span className="loader"/>Verificando sessão…</div>;
 return <div className="admin-login" data-theme="dark">
  <div className="login-landscape"/><a href="/" className="back-link"><ArrowLeft size={16}/>Voltar para o início</a>
  <main className="login-card glass">
   <div className="eyebrow">SEU ESPAÇO, DO SEU JEITO</div><h1>Bem-vindo de volta.</h1>
   <p role="status">{params.get('deleted')==='1'?'Sua conta foi apagada.':params.get('confirmed')==='1'?'E-mail confirmado. Entre na sua conta.':'Entre para cuidar da sua presença digital.'}</p>
   <form onSubmit={login} aria-busy={busy}>
    <label className="field"><span>Usuário ou e-mail</span><input type="text" required autoComplete="username" name="identifier" maxLength={254} placeholder="Seu usuário ou e-mail"/></label>
    <label className="field"><span>Senha</span><div className="password-input"><input type={showPassword?'text':'password'} required autoComplete="current-password" name="password" maxLength={256} placeholder="Sua senha"/><button type="button" onClick={()=>setShowPassword(value=>!value)} aria-label={showPassword?'Ocultar senha':'Mostrar senha'}>{showPassword?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>
    {error&&<p className="form-error" role="alert">{error}</p>}
    <button className="primary-button" disabled={busy}>{busy?<Loader2 size={17} className="spin"/>:<ArrowUp size={17} className="diagonal"/>}{busy?'Entrando…':'Entrar no meu espaço'}</button>
   </form>
   {registration&&<a className="secondary-button primary-button" href="/signup">Não tem conta? Criar conta</a>}
   <div className="secure-note"><ShieldCheck size={14}/>Acesso protegido</div>
  </main><p className="login-footer">Sua identidade. Suas conexões. Seu espaço.</p>
 </div>;
}
