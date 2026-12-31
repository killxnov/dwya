import { useEffect,useRef,useState } from 'react';
import { apiErrorMessage,requireOk } from './api';
import { categories } from './ProfileReport';
import './report.css';

const states={open:'Em análise',dismissed:'Encerrada sem restrição',restricted:'Restrito',restored:'Restaurado',sustained:'Restrição mantida'};
const appeals={none:'Sem contestação',pending:'Contestação em análise',restored:'Contestação acolhida',sustained:'Restrição mantida'};
const validId=id=>typeof id==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id);
const label=(map,key)=>Object.hasOwn(map,key)?map[key]:'Estado indisponível';
const date=value=>typeof value==='string'&&!Number.isNaN(Date.parse(value))?new Date(value).toLocaleString('pt-BR'):'Não informado';
const list=(data,key)=>{if(!Array.isArray(data?.[key])||data[key].length>50||data[key].some(row=>!validId(row?.id)))throw new Error('Resposta de moderação inválida.');return data[key];};
function Details({detail}){
 return <dl>{[
 ['Perfil',detail.username?'@'+detail.username:null],['Relato',detail.description],['Nome informado',detail.reporterName],['E-mail informado',detail.reporterEmail],['Motivo da decisão',detail.reason],['Contestação',detail.appealReason],['Decisão da contestação',detail.appealDecisionReason]
 ].filter(([,v])=>typeof v==='string'&&v).map(([title,value])=><div key={title}><dt>{title}</dt><dd>{value}</dd></div>)}</dl>;
}
const referenceKinds={whole_profile:'Perfil inteiro',profile_text:'Campo de texto',profile_media:'Imagem do perfil',link:'Link específico',link_icon:'Ícone de link'};
const referenceFields={name:'Nome',bio:'Biografia',role:'Descrição da atividade',location:'Localização',availability:'Disponibilidade',avatar:'Foto de perfil',banner:'Banner',seo_image:'Imagem de compartilhamento'};
const referenceStates={matched:'Referência técnica localizada',unavailable:'Referência indisponível',version_unconfirmed:'Versão não confirmada',ambiguous:'Referência ambígua'};
const declaredRoles={victim:'Vítima',representative:'Representante',public_prosecutor:'Ministério Público',police:'Autoridade policial',rights_entity:'Entidade de defesa de direitos',other:'Outra relação'};
function AdminReportReference({detail}){
 const reference=detail.reference,kind=reference?.kind,known=Object.hasOwn(referenceKinds,kind),field=Object.hasOwn(referenceFields,reference?.field)?referenceFields[reference.field]:null;
 const status=known&&Object.hasOwn(referenceStates,reference?.status)?referenceStates[reference.status]:'Referência não confirmada';
 const role=detail.kind==='formal'&&Object.hasOwn(declaredRoles,detail.reporterRoleDeclared)?declaredRoles[detail.reporterRoleDeclared]:null;
 return <><dl><div><dt>Conteúdo referido</dt><dd>{known?referenceKinds[kind]+(field?' · '+field:''):'Não especificado'}</dd></div><div><dt>Referência técnica</dt><dd>{status}</dd></div>{role&&<div><dt>Relação declarada (não verificada)</dt><dd>{role}</dd></div>}</dl><p>A referência técnica não comprova violação, identidade ou legitimidade. A análise da solicitação continua necessária.</p></>;
}
export function OwnerModeration({read,mutate,disabled}){
 const [notices,setNotices]=useState(null),[message,setMessage]=useState(''),[busy,setBusy]=useState(false);
 const lock=useRef(false),alive=useRef(true);
 async function refresh(signal){
  setMessage('');
  try{const next=list(await read('/api/profile-settings/moderation',{cache:'no-store',signal}),'notices');if(!signal?.aborted&&alive.current)setNotices(next);}
  catch(e){if(!signal?.aborted&&alive.current)setMessage(apiErrorMessage(e));}
 }
 useEffect(()=>{alive.current=true;const controller=new AbortController();refresh(controller.signal);return()=>{alive.current=false;controller.abort();};},[]);
 async function appeal(e,id){
  e.preventDefault();if(lock.current||disabled||!validId(id))return;
  const form=e.currentTarget,reason=String(new FormData(form).get('reason')||'').trim();
  if(!reason)return;
  lock.current=true;setBusy(true);setMessage('');
  try{requireOk(await mutate('/api/profile-settings/moderation/'+id+'/appeal',{method:'POST',body:JSON.stringify({reason})}));form.reset();await refresh();setMessage('Contestação enviada para análise.');}
  catch(err){setMessage(apiErrorMessage(err));}
  finally{lock.current=false;setBusy(false);}
 }
 return <section className="editor-card moderation-card"><h2>Moderação e contestação</h2><p>Consulte decisões referentes ao seu perfil e envie uma contestação quando disponível.</p>
 {message&&<p role="status">{message}</p>}
 <button type="button" className="secondary-button editor-action" disabled={busy||disabled} onClick={()=>refresh()}>Atualizar avisos</button>
 {notices&&notices.length===0&&<p>Nenhum aviso disponível.</p>}
 {notices?.map(row=><article key={row.id} className="moderation-item"><h3>{label(states,row.state)}</h3><p>{date(row.decisionAt)}. {row.appealState?label(appeals,row.appealState):''}</p><Details detail={{reason:row.reason,appealReason:row.appealReason,appealDecisionReason:row.appealDecisionReason}}/>
 {row.state==='restricted'&&row.appealState==='none'&&<form className="moderation-actions" onSubmit={e=>appeal(e,row.id)}><label>Motivo da contestação<textarea name="reason" required maxLength={800} rows={3} disabled={busy||disabled}/></label><button className="secondary-button editor-action" type="submit" disabled={busy||disabled}>Enviar contestação</button></form>}</article>)}
 </section>;
}
export default function ModerationPanel({session,onFailure}){
 const [rows,setRows]=useState(null),[cursor,setCursor]=useState(null),[selected,setSelected]=useState(null),[detail,setDetail]=useState(null),[busy,setBusy]=useState(false),[message,setMessage]=useState('');
 const lock=useRef(false),generation=useRef(0),controller=useRef(null);
 const resetDetail=()=>{generation.current++;controller.current?.abort();setSelected(null);setDetail(null);};
 useEffect(()=>{if(session.blocked)resetDetail();},[session.blocked]);
 useEffect(()=>{const clear=()=>{if(document.hidden)resetDetail();};document.addEventListener('visibilitychange',clear);return()=>{generation.current++;controller.current?.abort();document.removeEventListener('visibilitychange',clear);};},[]);
 async function run(operation){
  if(lock.current||session.blocked)return;
  lock.current=true;setBusy(true);setMessage('');
  try{await operation();}
  catch(err){if(err.code==='MFA_REQUIRED'){resetDetail();onFailure?.(err);}else if(err.code!=='CANCELLED')setMessage(apiErrorMessage(err));}
  finally{lock.current=false;setBusy(false);}
 }
 function load(next=null){run(async()=>{
  resetDetail();const data=await session.read('/api/admin/reports?limit=20'+(next?'&cursor='+encodeURIComponent(next):''),{cache:'no-store'});
  const records=list(data,'reports');if(data.nextCursor!==null&&!validId(data.nextCursor))throw new Error('Resposta de moderação inválida.');
  setRows(records);setCursor(data.nextCursor);
 });}
 function open(e){
  e.preventDefault();if(!validId(selected))return;
  const form=e.currentTarget,password=String(new FormData(form).get('password')||'');form.reset();
  run(async()=>{const request=++generation.current;controller.current=new AbortController();
   const value=await session.mutate('/api/admin/reports/'+selected+'/detail',{method:'POST',signal:controller.current.signal,body:JSON.stringify({password})});
   if(value.id!==selected)throw new Error('Resposta de moderação inválida.');
   if(generation.current===request&&!document.hidden)setDetail(value);
  });
 }
 function decide(e,appeal){
  e.preventDefault();if(!validId(detail?.id))return;
  const form=e.currentTarget,d=new FormData(form),action=d.get('action'),reason=String(d.get('reason')||'').trim(),password=String(d.get('password')||'');
  if(!reason||!(appeal?['restore','sustain']:detail.state==='open'?['dismiss','restrict']:['restore']).includes(action))return;
  form.reset();
  run(async()=>{
   requireOk(await session.mutate('/api/admin/reports/'+detail.id+(appeal?'/appeal-decision':'/decision'),{method:'POST',body:JSON.stringify({action,reason,password})}));
   resetDetail();setRows(null);setCursor(null);setMessage('Decisão registrada. Atualize a fila.');
  });
 }
 return <section className="editor-card moderation-card"><h2>Moderação</h2><p>Consulte solicitações sem expor seus relatos ou contatos na fila. O detalhe e as decisões exigem confirmação da senha.</p>
 <div className="moderation-buttons"><button type="button" className="secondary-button editor-action" disabled={busy||session.blocked} onClick={()=>load()}>Atualizar fila</button>{cursor&&<button type="button" className="secondary-button editor-action" disabled={busy||session.blocked} onClick={()=>load(cursor)}>Próxima página</button>}</div>
 {message&&<p role="status">{message}</p>}
 {rows&&rows.length===0&&<p>Nenhuma solicitação nesta página.</p>}
 {rows?.map(row=><article className="moderation-item" key={row.id}><h3>{label(categories,row.category)}</h3><p>{date(row.createdAt)}. {row.kind==='formal'?'Notificação formal':'Sinalização'}. {label(states,row.state)}.</p><button type="button" className="secondary-button editor-action" disabled={busy||session.blocked} onClick={()=>{resetDetail();setSelected(row.id);setMessage('');}}>Consultar detalhe</button></article>)}
 {selected&&!detail&&<form key={selected} onSubmit={open} className="moderation-actions"><h3>Acesso ao detalhe</h3><label>Confirme sua senha<input name="password" type="password" autoComplete="current-password" maxLength={256} required disabled={busy||session.blocked}/></label><div className="moderation-buttons"><button type="button" className="secondary-button editor-action" onClick={resetDetail} disabled={busy}>Cancelar</button><button type="submit" className="primary-button editor-action" disabled={busy||session.blocked}>Confirmar</button></div></form>}
 {detail&&<article className="moderation-item"><h3>Detalhe da solicitação</h3><p>{label(states,detail.state)}</p><Details detail={detail}/><AdminReportReference detail={detail}/>
 {(['open','restricted','sustained'].includes(detail.state)||detail.appealState==='pending')&&<form key={detail.id} onSubmit={e=>decide(e,detail.appealState==='pending')} className="moderation-actions">
 <label>Decisão<select name="action" defaultValue="" required disabled={busy||session.blocked}><option value="" disabled>Selecione</option>{detail.appealState==='pending'?<><option value="restore">Retirar esta restrição</option><option value="sustain">Manter restrição</option></>:detail.state==='open'?<><option value="dismiss">Encerrar sem restringir</option><option value="restrict">Restringir perfil</option></>:<option value="restore">Retirar esta restrição</option>}</select></label>
 <label>Fundamentação<textarea name="reason" required maxLength={800} rows={3} disabled={busy||session.blocked}/></label>
 <label>Confirme sua senha<input name="password" type="password" autoComplete="current-password" required maxLength={256} disabled={busy||session.blocked}/></label><p>A decisão será registrada para revisão. Retirar esta restrição não publica automaticamente o perfil nem remove outras proteções.</p><button type="submit" disabled={busy||session.blocked} className="primary-button editor-action">Registrar decisão</button></form>}
 <button type="button" className="secondary-button editor-action" disabled={busy} onClick={resetDetail}>Fechar detalhe</button></article>}
 </section>;
}
