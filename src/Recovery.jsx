import {useRef,useState} from 'react';
import { AuthActionError,AuthFieldWarning,AuthPassword,AuthPending,AuthShell,AuthSubmit,useAuthWarnings,warningAttributes } from './AuthShell';
import { api,apiErrorMessage,requireOk } from './api';
import useCooldown from './useCooldown.js';
import { announceSessionChange } from './usePrivateSession.js';

function DeletionRetry(){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[done,setDone]=useState(false);
 const sending=useRef(false),cooldown=useCooldown();
 async function submit(event){
  event.preventDefault();if(sending.current||cooldown.active())return;
  const form=event.currentTarget,fields=new FormData(form),email=String(fields.get('email')||'').trim(),password=String(fields.get('password')||'');
  if(!email||!password)return;
  sending.current=true;setBusy(true);setError('');
  try{requireOk(await api('/api/auth/deletion/retry',{method:'POST',body:JSON.stringify({email,password})}));form.reset();announceSessionChange();setDone(true);}
  catch(e){if(e.status===429)cooldown.start(e.retryAfter||60);setError(e.status===401?'Não foi possível confirmar uma exclusão pendente com os dados informados.':apiErrorMessage(e));}
  finally{sending.current=false;setBusy(false);if(form.elements.password)form.elements.password.value='';}
 }
 return <AuthShell title="Retomar exclusão de conta" description="Esta ação é permanente. Use apenas se você já solicitou apagar sua conta e o servidor não concluiu a operação." footer={<a href="/login">Voltar para entrar</a>}>
  {done?<p className="auth-feedback" role="status">O servidor confirmou a conclusão da exclusão.</p>:<form className="auth-form" onSubmit={submit} aria-busy={busy}>
   <div className="auth-field"><label htmlFor="delete-email">E-mail</label><input id="delete-email" name="email" type="email" autoComplete="email" maxLength={254} required disabled={busy}/></div>
   <AuthPassword autoComplete="current-password" disabled={busy}/>
   <AuthActionError message={error}/>
   <button className="auth-submit destructive" type="submit" disabled={busy||cooldown.seconds>0}>{busy?'Concluindo.':'Concluir exclusão definitiva'}</button>
   {cooldown.seconds>0&&<p className="auth-feedback">Aguarde {cooldown.seconds}s.</p>}
  </form>}
 </AuthShell>;
}
function PasswordRecovery(){
 const [email,setEmail]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState('');
 const sending=useRef(false),cooldown=useCooldown(),resendCooldown=useCooldown();
 const {warnings,report,clear}=useAuthWarnings();
 async function request(address){
  requireOk(await api('/api/auth/recovery/request',{method:'POST',body:JSON.stringify({email:address})}));
  setEmail(address);resendCooldown.start(60);setNotice('Se existir uma conta elegível, enviaremos um código ao e-mail informado.');
 }
 async function submit(event){
  event.preventDefault();if(sending.current||cooldown.active())return;
  const form=event.currentTarget,fields=new FormData(form),next={};
  const address=String(fields.get('email')||'').trim(),code=String(fields.get('code')||'').trim(),password=String(fields.get('password')||'');
  if(!email){if(!address||!form.elements.email?.validity.valid)next.email='Informe um e-mail válido.';}
  else{
   if(!/^\d{6,10}$/.test(code))next.code='Informe o código recebido por e-mail.';
   if([...password].length<15)next.password='Use pelo menos 15 caracteres.';
   else if(new TextEncoder().encode(password).length>72)next.password='Use até 72 bytes UTF-8 (acentos e emojis ocupam mais bytes).';
   if(password!==String(fields.get('confirmation')||''))next.confirmation='As senhas precisam ser iguais.';
  }
  report(form,next);setError('');if(Object.keys(next).length)return;
  sending.current=true;setBusy(true);
  try{
   if(!email)await request(address);
   else {requireOk(await api('/api/auth/recovery/reset',{method:'POST',body:JSON.stringify({email,code,password})}));announceSessionChange();location.replace('/login');}
  }catch(e){if(e.status===429)cooldown.start(e.retryAfter||60);setError(apiErrorMessage(e));}
  finally{sending.current=false;setBusy(false);if(form.elements.code)form.elements.code.value='';if(form.elements.password)form.elements.password.value='';if(form.elements.confirmation)form.elements.confirmation.value='';}
 }
 async function resend(){
  if(!email||sending.current||resendCooldown.active())return;
  sending.current=true;setBusy(true);setError('');
  try{await request(email);}catch(e){if(e.status===429)resendCooldown.start(e.retryAfter||60);setError(apiErrorMessage(e));}
  finally{sending.current=false;setBusy(false);}
 }
 return <AuthShell title="Recuperar acesso" description={email?'Digite o código e escolha uma nova senha.':'Informe o e-mail associado à sua conta.'} footer={<a href="/login">Voltar para entrar</a>}>
  <AuthPending message={busy?'Processando.':''}/>
  <form className="auth-form" noValidate onSubmit={submit} onInput={clear} aria-busy={busy}>
  {!email?<div className="auth-field"><label htmlFor="recovery-email">E-mail</label><input id="recovery-email" name="email" type="email" autoComplete="email" required maxLength={254} disabled={busy} {...warningAttributes('email',warnings.email)}/><AuthFieldWarning field="email" message={warnings.email}/></div>:<>
   {notice&&<p role="status" className="auth-feedback">{notice}</p>}
   <div className="auth-field"><label htmlFor="recovery-code">Código de recuperação</label><input id="recovery-code" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={10} required disabled={busy} {...warningAttributes('code',warnings.code)}/><AuthFieldWarning field="code" message={warnings.code}/></div>
   <AuthPassword label="Nova senha" minLength={15} autoComplete="new-password" disabled={busy} warning={warnings.password}/><p className="auth-feedback">Use ao menos 15 caracteres e até 72 bytes UTF-8. Acentos e emojis ocupam mais bytes.</p>
   <AuthPassword label="Confirme a nova senha" name="confirmation" minLength={15} autoComplete="new-password" disabled={busy} warning={warnings.confirmation}/>
  </>}
  <AuthActionError message={error}/>
  <AuthSubmit busy={busy} disabled={cooldown.seconds>0} pendingLabel="Processando.">{email?'Redefinir senha':'Solicitar código'}</AuthSubmit>
  {cooldown.seconds>0&&<p className="auth-feedback">Aguarde {cooldown.seconds}s.</p>}
  {email&&<div className="auth-extra-actions"><button type="button" className="text-button" disabled={busy||resendCooldown.seconds>0} onClick={resend}>{resendCooldown.seconds>0?`Reenviar em ${resendCooldown.seconds}s`:'Solicitar novo código'}</button><button type="button" className="text-button" disabled={busy} onClick={()=>{setEmail('');setError('');setNotice('');}}>Usar outro e-mail</button></div>}
  </form>
 </AuthShell>;
}

export default function Recovery(){return new URLSearchParams(location.search).get("exclusao")==="1"?<DeletionRetry/>:<PasswordRecovery/>;}
