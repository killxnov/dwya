import { useEffect,useRef,useState } from 'react';
import { apiErrorMessage,requireOk } from './api';
import './report.css';

const validId=value=>typeof value==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value);
const validUsername=value=>typeof value==='string'&&/^[a-zA-Z0-9_.-]{1,40}$/.test(value);
const denyReasons={insufficient_assurance:'Informação insuficiente para análise',legal_review_required:'Revisão jurídica necessária',safety_concern:'Preocupação de segurança',moderation_restricted:'Restrição de moderação'};

export default function AgeReviewQueue({session,onFailure}){
 const [rows,setRows]=useState(null),[cursor,setCursor]=useState(null),[message,setMessage]=useState(''),[busy,setBusy]=useState(false),[approvalEnabled,setApprovalEnabled]=useState(false);
 const [selected,setSelected]=useState(null),[action,setAction]=useState('');
 const lock=useRef(false),generation=useRef(0);
 const selectedRow=rows?.find(row=>row.ownerId===selected);
 const canApprove=approvalEnabled&&selectedRow?.canApprove===true&&!selectedRow?.safetyReviewRequired&&selectedRow?.reviewNeeded===true;
 const canDeny=selectedRow?.canDeny===true;
 function clearDecision(){setSelected(null);setAction('');}
 function clearQueue(){generation.current++;setRows(null);setCursor(null);setApprovalEnabled(false);clearDecision();}
 useEffect(()=>{if(session.blocked)clearQueue();},[session.blocked]);
 useEffect(()=>{const hide=()=>{if(document.hidden)clearQueue();};document.addEventListener('visibilitychange',hide);return()=>{generation.current++;document.removeEventListener('visibilitychange',hide);};},[]);
 async function run(operation){
  if(lock.current||session.blocked)return;
  lock.current=true;setBusy(true);setMessage('');
  const request=++generation.current;
  try{await operation(request);}
  catch(e){
   if(e.code==='MFA_REQUIRED'){clearQueue();onFailure?.(e);}
   else if(e.status===409){clearQueue();setMessage('A revisão está indisponível ou o estado da conta mudou. Atualize a fila e confira as condições antes de tentar novamente.');}
   else if(generation.current===request)setMessage(apiErrorMessage(e));
  }finally{lock.current=false;setBusy(false);}
 }
 function load(next=null){clearDecision();run(async request=>{
   setRows(null);setCursor(null);setApprovalEnabled(false);
   const data=await session.read('/api/admin/age-reviews?limit=20'+(next?'&cursor='+encodeURIComponent(next):''),{cache:'no-store'});
   if(!Array.isArray(data?.reviews)||data.reviews.length>20||(data.nextCursor!==null&&!validId(data.nextCursor))||
    data.reviews.some(row=>!row||!validId(row.ownerId)||!validUsername(row.username)||typeof row.reviewNeeded!=='boolean'||typeof row.safetyReviewRequired!=='boolean'||typeof row.hasPublished!=='boolean'))throw new Error('Resposta de revisão inválida.');
   if(generation.current!==request||document.hidden)return;
   setRows(data.reviews.map(({ownerId,username,reviewNeeded,safetyReviewRequired,hasPublished,canApprove,canDeny})=>({ownerId,username,reviewNeeded,safetyReviewRequired,hasPublished,canApprove:canApprove===true,canDeny:canDeny===true})));
   setApprovalEnabled(data.approvalEnabled===true);setCursor(data.nextCursor);
 });}
 function decide(e){
  e.preventDefault();if(lock.current||session.blocked||!selectedRow)return;
  const form=e.currentTarget,d=new FormData(form);
  const reasonCode=action==='approve'?'low_risk_self_declaration_accepted':String(d.get('reasonCode')||'');
  if((action==='approve'&&!canApprove)||(action==='deny'&&(!canDeny||!Object.hasOwn(denyReasons,reasonCode)))||!['approve','deny'].includes(action))return;
  const password=String(d.get('password')||'');if(!password)return;
  form.reset();
  run(async request=>{
   requireOk(await session.mutate('/api/admin/age-reviews/'+selectedRow.ownerId+'/decision',{method:'POST',body:JSON.stringify({action,reasonCode,password})}));
   if(generation.current!==request)return;
   clearQueue();setMessage('Decisão registrada. Nenhuma publicação foi realizada automaticamente. Atualize a fila para consultar o estado atual.');
  });
 }
 return <section className="editor-card moderation-card">
  <h2>Revisões de segurança da conta</h2>
  <p>Revisão operacional, não comprovação de idade. A lista identifica apenas a conta pelo nome de usuário, sem data de nascimento, documentos ou faixa etária exata.</p>
  <div className="moderation-buttons"><button className="secondary-button editor-action" type="button" disabled={busy||session.blocked} onClick={()=>load()}>Atualizar revisões</button>{cursor&&<button className="secondary-button editor-action" type="button" disabled={busy||session.blocked} onClick={()=>load(cursor)}>Próxima página de revisões</button>}</div>
  {message&&<p role="status">{message}</p>}
  {rows&&!approvalEnabled&&<p role="status">A aprovação operacional está indisponível enquanto a política e seus critérios aplicáveis não estiverem habilitados. É possível manter uma revisão pendente por motivo previsto.</p>}
  {rows&&rows.length===0&&<p>Nenhuma revisão nesta página.</p>}
  {rows?.map(row=><article key={row.ownerId} className="moderation-item"><h3>@{row.username}</h3><p>{row.safetyReviewRequired?'Revisão de segurança necessária':row.reviewNeeded?'Declaração pendente de revisão':'Revisão registrada'}. {row.hasPublished?'Existe uma versão publicada anterior.':'Nenhuma versão publicada.'}</p><button type="button" className="secondary-button editor-action" disabled={busy||session.blocked||(!(approvalEnabled&&row.canApprove)&&!row.canDeny)} onClick={()=>{setSelected(row.ownerId);setAction('');setMessage('');}}>Revisar conta</button></article>)}
  {selectedRow&&<form className="moderation-actions" key={selected} onSubmit={decide} aria-busy={busy}>
   <h3>Revisão de @{selectedRow.username}</h3>
   <label>Decisão<select value={action} onChange={e=>setAction(e.target.value)} required disabled={busy||session.blocked}>
    <option value="" disabled>Selecione</option><option value="approve" disabled={!canApprove}>Aceitar declaração para revisão operacional</option><option value="deny" disabled={!canDeny}>Manter ou reabrir revisão</option>
   </select></label>
   {!canApprove&&<p>A aceitação não está disponível para esta conta nas condições atuais.</p>}
   {action==='approve'&&<p>Motivo: critério de baixo risco para autodeclaração aceito na avaliação aplicável. Isso não verifica a idade e não publica o perfil.</p>}
   {action==='deny'&&<label>Motivo<select name="reasonCode" required defaultValue="" disabled={busy||session.blocked}><option value="" disabled>Selecione o motivo</option>{Object.entries(denyReasons).map(([code,label])=><option value={code} key={code}>{label}</option>)}</select></label>}
   {action&&<><label>Confirme sua senha<input name="password" type="password" autoComplete="current-password" maxLength={256} required disabled={busy||session.blocked}/></label><p>Esta decisão será registrada. Não altera automaticamente o perfil publicado, não comprova idade e não remove restrições de moderação.</p></>}
   <div className="moderation-buttons"><button type="button" className="secondary-button editor-action" disabled={busy} onClick={clearDecision}>Cancelar revisão</button><button type="submit" className="primary-button editor-action" disabled={!action||busy||session.blocked||(action==='approve'&&!canApprove)||(action==='deny'&&!canDeny)}>Registrar revisão</button></div>
  </form>}
 </section>;
}
