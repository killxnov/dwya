import {useEffect,useRef,useState} from 'react';
import { apiErrorMessage,requireOk } from './api';
import { AuthActionError,AuthPassword,AuthPending,AuthSubmit } from './AuthShell';
import useCooldown from './useCooldown.js';
import './admin-mfa.css';

function qrImage(value){
 if(typeof value!=='string'||value.length>100000)return '';
 if(/^data:image\/svg\+xml(?:;utf-8|;charset=utf-8|;base64)?,/i.test(value))return value;
 if(/^\s*<svg[\s>]/i.test(value))return 'data:image/svg+xml,'+encodeURIComponent(value);
 return '';
}
export default function AdminMfa({session,onVerified,onInvalid,purpose='administration'}){
 const [status,setStatus]=useState(null),[error,setError]=useState(''),[busy,setBusy]=useState(false);
 const [enrollment,setEnrollment]=useState(null),[factorId,setFactorId]=useState(''),[challengeId,setChallengeId]=useState('');
 const sending=useRef(false),cooldown=useCooldown();
 const invalid=useRef(onInvalid);invalid.current=onInvalid;
 async function readStatus(){
  try{
   const result=await session.read('/api/admin/mfa/status',{cache:'no-store'});
   if(!['aal1','aal2'].includes(result.aal)||!Array.isArray(result.factors))throw new Error('Não foi possível validar os fatores disponíveis.');
   const factors=result.factors.filter(f=>f&&typeof f.id==='string'&&f.id&&['verified','unverified'].includes(f.status));
   const canEnroll=result.canEnroll===true&&result.configurationRequired!==true;
   const configurationRequired=result.configurationRequired===true||(!canEnroll&&!factors.some(f=>f.status==='verified'));
   setStatus({aal:result.aal,factors,canEnroll,configurationRequired});
   setFactorId(current=>factors.some(f=>f.id===current&&f.status==='verified')?current:factors.find(f=>f.status==='verified')?.id||'');
   if(!canEnroll)setEnrollment(null);
   if(configurationRequired)setChallengeId('');
  }catch(e){if(e.status===401)invalid.current?.();setError(apiErrorMessage(e));}
 }
 useEffect(()=>{readStatus();},[]);
 const verified=status?.factors?.filter(f=>f.status==='verified')||[];
 const canEnroll=status?.canEnroll===true,managed=status?.configurationRequired===true;
 async function challenge(id){
  if(managed||!id||(!verified.some(f=>f.id===id)&&!(canEnroll&&enrollment&&id===factorId)))return;
  const result=await session.mutate('/api/admin/mfa/challenge',{method:'POST',body:JSON.stringify({factorId:id})});
  if(typeof result.challengeId!=='string'||!result.challengeId)throw new Error('O servidor não confirmou o desafio.');
  setChallengeId(result.challengeId);
 }
 async function run(task){
  if(sending.current||cooldown.active())return;
  sending.current=true;setBusy(true);setError('');
  try{await task();}
  catch(e){if(e.status===401)invalid.current?.();if(e.status===429)cooldown.start(e.retryAfter||60);setError(apiErrorMessage(e));}
  finally{sending.current=false;setBusy(false);}
 }
 async function enroll(event){
  event.preventDefault();const form=event.currentTarget,password=String(new FormData(form).get('password')||'');
  if(!password||!canEnroll||managed||verified.length>0)return;
  await run(async()=>{
   try{
    const result=await session.mutate('/api/admin/mfa/enroll',{method:'POST',body:JSON.stringify({password})});
    const qr=qrImage(result.qrCode);
    if(typeof result.id!=='string'||!result.id||!qr||typeof result.secret!=='string'||!result.secret)throw new Error('O servidor retornou dados inesperados do autenticador.');
    setEnrollment({qr});setFactorId(result.id);setChallengeId('');
   }finally{form.reset();}
  });
 }
 async function verify(event){
  event.preventDefault();const form=event.currentTarget,code=String(new FormData(form).get('code')||'').trim();
  if(managed||!challengeId||!factorId)return;
  if(!/^\d{6}$/.test(code)){setError('Informe os seis dígitos do aplicativo autenticador.');return;}
  await run(async()=>{
   try{
    const result=requireOk(await session.mutate('/api/admin/mfa/verify',{method:'POST',body:JSON.stringify({factorId,challengeId,code})}));
    setEnrollment(null);setChallengeId('');await onVerified(result.csrf);
   }finally{form.reset();}
  });
 }
 const disabled=busy||cooldown.seconds>0;
 return <section className="editor-card admin-mfa" aria-labelledby="mfa-title">
  <h1 id="mfa-title">Autenticação em duas etapas</h1>
  <p>{purpose==='profile'?'Confirme o código do aplicativo autenticador para acessar as configurações da sua conta.':'A administração precisa de um código temporário do seu aplicativo autenticador.'}</p>
  <AuthPending message={busy?'Processando.':''}/>
  {!status&&!error&&<p role="status">Verificando fatores de autenticação.</p>}
  {!status&&error&&<button type="button" className="secondary-button" onClick={()=>run(readStatus)} disabled={disabled}>Tentar novamente</button>}
  {status&&managed&&<div className="auth-form" role="status">
   <p>A configuração deste acesso é gerenciada pelo proprietário do site. Conclua o provisionamento seguro do autenticador para continuar.</p>
   <button type="button" className="secondary-button" disabled={disabled} onClick={()=>run(readStatus)}>Verificar novamente</button>
  </div>}
  {status&&canEnroll&&!managed&&!enrollment&&!challengeId&&verified.length===0&&<form className="auth-form" onSubmit={enroll} aria-busy={busy}>
   <p>Confirme sua senha para configurar um autenticador TOTP. Guarde o acesso ao aplicativo; sem ele, será necessário um procedimento seguro de recuperação.</p>
   <AuthPassword autoComplete="current-password" disabled={disabled}/>
   <AuthSubmit busy={busy} disabled={disabled} pendingLabel="Configurando.">Configurar autenticador</AuthSubmit>
  </form>}
  {status&&!managed&&!enrollment&&!challengeId&&verified.length>0&&<div className="auth-form">
   <label className="auth-field"><span>Autenticador</span><select value={factorId} disabled={disabled} onChange={e=>setFactorId(e.target.value)}>{verified.map((f,i)=><option value={f.id} key={f.id}>{verified.length===1?'Autenticador cadastrado':`Autenticador ${i+1}`}</option>)}</select></label>
   <button className="primary-button" type="button" disabled={disabled||!factorId} onClick={()=>run(()=>challenge(factorId))}>Continuar</button>
  </div>}
  {canEnroll&&!managed&&enrollment&&<div className="mfa-enrollment">
   <p>Escaneie o QR code no aplicativo autenticador. Não compartilhe a imagem nem o código de configuração.</p>
   <img className="mfa-qr" src={enrollment.qr} alt="QR code de configuração do autenticador" width="180" height="180"/>
   {!challengeId&&<button type="button" className="primary-button" disabled={disabled||!factorId} onClick={()=>run(()=>challenge(factorId))}>Já configurei o autenticador</button>}
  </div>}
  {!managed&&challengeId&&<form className="auth-form" onSubmit={verify} aria-busy={busy}>
   <div className="auth-field"><label htmlFor="admin-mfa-code">Código de seis dígitos</label><input id="admin-mfa-code" name="code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} pattern="[0-9]{6}" required disabled={disabled}/></div>
   <AuthSubmit busy={busy} disabled={disabled} pendingLabel="Verificando.">Verificar e continuar</AuthSubmit>
   <button type="button" className="secondary-button" disabled={disabled} onClick={()=>run(()=>challenge(factorId))}>Solicitar novo desafio</button>
  </form>}
  <AuthActionError message={error}/>
  {cooldown.seconds>0&&<p>Aguarde {cooldown.seconds}s para tentar novamente.</p>}
 </section>;
}
