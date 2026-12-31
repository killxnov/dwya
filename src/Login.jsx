import { useEffect, useRef, useState } from 'react';
import { AuthActionError, AuthLoading, AuthPending, AuthFieldWarning, AuthPassword, AuthShell, AuthSubmit, useAuthWarnings, warningAttributes } from './AuthShell';
import { api, apiErrorMessage, requireOk } from './api';
import { announceSessionChange } from './usePrivateSession.js';
import useCooldown from './useCooldown.js';

export default function Login(){
 const params=new URLSearchParams(location.search);
 const destination=['admin','gerenciar-site'].includes(params.get('next'))?'/gerenciar-site':'/perfil';
 const sending=useRef(false);
 const cooldown=useCooldown();
 const [checking,setChecking]=useState(true),[registration,setRegistration]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const { warnings, report, clear } = useAuthWarnings();
 useEffect(()=>{
  let active=true;
  api('/api/auth/options').then(d=>{if(active)setRegistration(d.registration===true);}).catch(()=>{});
  api('/api/me',{cache:'no-store'}).then(data=>{if(active&&typeof data.csrf==='string'&&data.csrf)location.replace(data.deletionPending===true?'/perfil':destination);else if(active)setChecking(false);}).catch(()=>{if(active)setChecking(false);});
  return ()=>{active=false;};
 },[destination]);
 async function login(event){
  event.preventDefault();
  if(sending.current||cooldown.active())return;
  const form=event.currentTarget;
  const fields=new FormData(form);
  const identifier=String(fields.get('identifier')||'').trim(),password=String(fields.get('password')||'');
  const next={};
  if(!identifier)next.identifier='Informe seu usuário ou e-mail.';
  if(!password)next.password='Informe sua senha.';
  report(form,next);
  setError('');
  if(Object.keys(next).length)return;
  sending.current=true;setBusy(true);
  try{
   const result=requireOk(await api('/api/login',{method:'POST',body:JSON.stringify({identifier,password})}));
   form.reset();announceSessionChange();location.replace(result.deletionPending===true?'/perfil':destination);
  }catch(err){
   if(err.status===429){cooldown.start(err.retryAfter||60);setError(apiErrorMessage(err));}
   else if(!err.status||err.status>=500||err.status===200)setError(apiErrorMessage(err));
   else setError('Não foi possível entrar com os dados informados.');
   form.reset();sending.current=false;setBusy(false);
  }
 }
 if(checking)return <AuthLoading title="Entrar" message="Verificando sessão…"/>;
 const notice='';
 return (
  <AuthShell title="Entrar" description="Acesse sua conta para editar e publicar seu perfil."
   footer={registration && <>Ainda não tem conta? <a href="/signup">Criar conta</a></>}>
   {notice && <p className="auth-feedback" role="status">{notice}</p>}
   <AuthPending message={busy ? "Entrando…" : ""}/>
   <form className="auth-form" noValidate onSubmit={login} onInput={clear} aria-busy={busy}>
    <div className="auth-field">
     <label htmlFor="auth-identifier">Usuário ou e-mail</label>
     <input id="auth-identifier" type="text" required autoComplete="username" autoCapitalize="none" spellCheck={false} name="identifier" maxLength={254} disabled={busy} {...warningAttributes('identifier', warnings.identifier)} />
     <AuthFieldWarning field="identifier" message={warnings.identifier} />
    </div>
    <AuthPassword autoComplete="current-password" disabled={busy} warning={warnings.password} />
    <AuthActionError message={error}/>
    <AuthSubmit busy={busy} disabled={cooldown.seconds>0} pendingLabel="Entrando.">Entrar</AuthSubmit>
    {cooldown.seconds>0&&<p role="status" aria-live="off" className="auth-feedback">Tente novamente em {cooldown.seconds}s.</p>}
    <p className="auth-footer auth-recovery-link"><a href="/recuperar-senha">Esqueci minha senha</a></p>
   </form>
  </AuthShell>
 );
}
