import { useEffect,useRef,useState } from 'react';
import { api,apiErrorMessage,requireOk } from './api';
import './report.css';

export const categories={child_safety:'Segurança de crianças e adolescentes',harassment:'Assédio',privacy:'Privacidade',impersonation:'Falsa identidade',illegal_content:'Conteúdo ilegal',other:'Outro motivo'};

export default function ProfileReport({username}){
 const dialog=useRef(null),lock=useRef(false),trigger=useRef(null);
 const [open,setOpen]=useState(false),[kind,setKind]=useState('signal'),[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[done,setDone]=useState(false);
 function close(){if(lock.current)return;dialog.current?.close();}
 function closed(){setOpen(false);setKind('signal');setMessage('');setDone(false);trigger.current?.focus();}
 function show(){if(!open)setOpen(true);}
 useEffect(()=>{if(open&&!dialog.current?.open)dialog.current?.showModal();},[open]);
 async function submit(e){
  e.preventDefault();if(lock.current||done)return;
  const form=e.currentTarget,d=new FormData(form);
  const category=d.get('category');
  if(!Object.hasOwn(categories,category))return;
  const payload={username,kind,category,description:String(d.get('description')||'').trim()};
  if(kind==='formal'){payload.reporterName=String(d.get('reporterName')||'').trim();payload.reporterEmail=String(d.get('reporterEmail')||'').trim();}
  lock.current=true;setBusy(true);setMessage('');
  try{requireOk(await api('/api/reports',{method:'POST',body:JSON.stringify(payload)}));form.reset();setDone(true);}
  catch(err){setMessage(apiErrorMessage(err));}
  finally{lock.current=false;setBusy(false);}
 }
 return <><button ref={trigger} type="button" disabled={open} className="profile-report-trigger" onClick={show}>Denunciar perfil</button>
 <dialog ref={dialog} className="report-dialog" aria-labelledby="report-title" onClose={closed} onCancel={e=>{if(lock.current)e.preventDefault();}}>
 {open&&<><h2 id="report-title">Denunciar perfil</h2>
 {done?<><p role="status">Solicitação enviada. Este retorno não confirma uma violação nem seu resultado.</p><button type="button" className="primary-button" onClick={close}>Fechar</button></>:
 <><p>Informe uma preocupação sobre este perfil. Não envie imagens íntimas, documentos, dados pessoais de crianças ou cópias de material ilegal.</p>
 <form onSubmit={submit} className="report-form" aria-busy={busy}>
 <fieldset disabled={busy}><legend>Tipo de solicitação</legend>
 <label className="report-choice"><input type="radio" name="kind" value="signal" checked={kind==='signal'} onChange={()=>setKind('signal')}/> Sinalização sem identificação</label>
 <label className="report-choice"><input type="radio" name="kind" value="formal" checked={kind==='formal'} onChange={()=>setKind('formal')}/> Notificação formal identificada</label></fieldset>
 <label>Motivo<select name="category" defaultValue="" required disabled={busy}><option value="" disabled>Selecione um motivo</option>{Object.entries(categories).map(([key,label])=><option value={key} key={key}>{label}</option>)}</select></label>
 <label>Relato breve (opcional)<textarea name="description" rows={3} maxLength={800} disabled={busy}/></label>
 {kind==='formal'&&<><p>Informe seu contato para análise da notificação formal. A identidade é declarada, não verificada pelo formulário.</p><label>Nome<input name="reporterName" required maxLength={120} disabled={busy}/></label><label>E-mail<input name="reporterEmail" type="email" required maxLength={254} disabled={busy}/></label></>}
 <p>O DWYA pode tratar informações técnicas para prevenir abuso. Em situação de risco imediato, procure os serviços públicos competentes. Consulte a <a href="/privacidade">Política de Privacidade</a>.</p>
 {message&&<div role="alert"><p>{message}</p><p>Se não conseguir enviar, consulte as orientações de contato na <a href="/privacidade">Política de Privacidade</a>.</p></div>}
 <div className="report-actions"><button type="button" className="secondary-button" onClick={close} disabled={busy}>Cancelar</button><button type="submit" className="primary-button" disabled={busy}>{busy?'Enviando.':'Enviar'}</button></div>
 </form></>}</>}
 </dialog></>;
}
