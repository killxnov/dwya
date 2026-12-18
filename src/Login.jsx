import { useEffect, useState } from 'react';
import { AuthFieldWarning, AuthPassword, AuthShell, AuthSubmit, useAuthWarnings, warningAttributes } from './AuthShell';
import { api } from './api';

export default function Login(){
 const params=new URLSearchParams(location.search);
 const destination=params.get('next')==='admin'?'/admin':'/perfil';
 const [checking,setChecking]=useState(true),[registration,setRegistration]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const { warnings, report, clear } = useAuthWarnings();
 useEffect(()=>{
  let active=true;
  api('/api/auth/options').then(d=>{if(active)setRegistration(d.registration===true);}).catch(()=>{});
  api('/api/me',{cache:'no-store'}).then(()=>{if(active)location.replace(destination);}).catch(()=>{if(active)setChecking(false);});
  return ()=>{active=false;};
 },[destination]);
 async function login(event){
  event.preventDefault();
  if(busy)return;
  const form=event.currentTarget;
  const fields=new FormData(form);
  const identifier=String(fields.get('identifier')||'').trim(),password=String(fields.get('password')||'');
  const next={};
  if(!identifier)next.identifier='Informe seu usuário ou e-mail.';
  if(!password)next.password='Informe sua senha.';
  report(form,next);
  setError('');
  if(Object.keys(next).length)return;
  setBusy(true);
  try{
   await api('/api/login',{method:'POST',body:JSON.stringify({identifier,password})});
   form.reset();location.replace(destination);
  }catch(err){setError(err.message);setBusy(false);}
 }
 if(checking)return <div className="loading-screen"><span className="loader"/>Verificando sessão…</div>;
 const notice=params.get('deleted')==='1'?'Sua conta foi apagada.':params.get('confirmed')==='1'?'E-mail confirmado. Você já pode entrar.':'';
 return (
  <AuthShell title="Entrar" description="Acesse sua conta para editar e publicar seu perfil."
   footer={registration && <>Ainda não tem conta? <a href="/signup">Criar conta</a></>}>
   {notice && <p className="auth-feedback" role="status">{notice}</p>}
   <form className="auth-form" noValidate onSubmit={login} onInput={clear} aria-busy={busy}>
    <div className="auth-field">
     <label htmlFor="auth-identifier">Usuário ou e-mail</label>
     <input id="auth-identifier" type="text" required autoComplete="username" autoCapitalize="none" spellCheck={false} name="identifier" maxLength={254} disabled={busy} {...warningAttributes('identifier', warnings.identifier)} />
     <AuthFieldWarning field="identifier" message={warnings.identifier} />
    </div>
    <AuthPassword autoComplete="current-password" disabled={busy} warning={warnings.password} />
    {error && <p className="auth-error" role="alert">{error}</p>}
    <AuthSubmit busy={busy} pendingLabel="Entrando…">Entrar</AuthSubmit>
   </form>
  </AuthShell>
 );
}
