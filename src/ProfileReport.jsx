import {useEffect,useId,useRef,useState} from 'react';
import {Check,ChevronDown} from 'lucide-react';
import {AuthFieldWarning,AuthShell,AuthSubmit,useAuthWarnings,warningAttributes} from './AuthShell';
import {api,apiErrorMessage,requireOk} from './api';
import {isLegacyUsername,usernameError} from './username-rules.js';
import {WHOLE_PROFILE,normalizeReportUsername,reportReference} from './report-context.js';
import './report.css';

export const categories={child_safety:'Segurança de crianças e adolescentes',harassment:'Assédio',privacy:'Privacidade',impersonation:'Falsa identidade',illegal_content:'Conteúdo ilegal',other:'Outro motivo'};
const reasons=Object.entries(categories);
const reporterRoles={victim:"Vítima",representative:"Representante",public_prosecutor:"Ministério Público",police:"Autoridade policial",rights_entity:"Entidade de defesa de direitos",other:"Outra relação"};
const roleOptions=Object.entries(reporterRoles);

function ReportPicker({value,onChange,disabled,warning,options,name,label,placeholder,required=false}){
 const id=useId(),root=useRef(null),trigger=useRef(null),typeahead=useRef({text:'',at:0});
 const [open,setOpen]=useState(false),[active,setActive]=useState(0);
 const selected=options.findIndex(([key])=>key===value);
 function choose(index){onChange(options[index][0]);setOpen(false);trigger.current?.focus();}
 function show(index=selected<0?0:selected){setActive(index);setOpen(true);}
 useEffect(()=>{
  if(!open)return;
  function outside(event){if(!root.current?.contains(event.target))setOpen(false);}
  document.addEventListener('pointerdown',outside);
  return()=>document.removeEventListener('pointerdown',outside);
 },[open]);
 useEffect(()=>{if(disabled)setOpen(false);},[disabled]);
 useEffect(()=>{
  if(!open)return;
  const list=document.getElementById(id+'-options'),option=document.getElementById(id+'-option-'+active);if(!list||!option)return;
  const top=option.offsetTop,bottom=top+option.offsetHeight;if(top<list.scrollTop)list.scrollTop=top;else if(bottom>list.scrollTop+list.clientHeight)list.scrollTop=bottom-list.clientHeight;
 },[id,open,active]);
 function keyboard(e){
  if(disabled)return;
  const key=e.key,move=direction=>setActive(i=>(i+direction+options.length)%options.length);
  if(key==='ArrowDown'||key==='ArrowUp'){e.preventDefault();if(!open)show(selected<0?(key==='ArrowUp'?options.length-1:0):selected);else move(key==='ArrowDown'?1:-1);return;}
  if(key==='Home'||key==='End'){e.preventDefault();show(key==='Home'?0:options.length-1);return;}
  if(key==='Enter'||key===' '){e.preventDefault();if(open)choose(active);else show();return;}
  if(key==='Escape'&&open){e.preventDefault();setOpen(false);return;}
  if(key==='Tab'){setOpen(false);return;}
  if(key.length===1&&!e.ctrlKey&&!e.metaKey&&!e.altKey){
   const now=Date.now(),previous=typeahead.current;
   const text=(now-previous.at<650?previous.text:'')+key.toLocaleLowerCase('pt-BR');typeahead.current={text,at:now};
   const candidate=options.findIndex(([,label])=>label.toLocaleLowerCase('pt-BR').startsWith(text));
   if(candidate>=0){e.preventDefault();show(candidate);}
  }
 }
 return <div className="report-reason" ref={root}>
  <span id={id+'-label'} className="report-label">{label}</span>
  <button ref={trigger} name={name} type="button" className="secondary-button editor-link-icon-trigger report-reason-trigger" role="combobox" aria-required={required||undefined} aria-labelledby={id+'-label'} aria-controls={id+'-options'} aria-expanded={open} aria-haspopup="listbox" aria-activedescendant={open?id+'-option-'+active:undefined} {...warningAttributes(name,warning)} disabled={disabled} onClick={()=>open?setOpen(false):show()} onKeyDown={keyboard}>
   <span>{selected>=0?options[selected][1]:placeholder}</span><ChevronDown size={16} aria-hidden="true"/>
  </button>
  <div id={id+'-options'} className="report-reason-options" role="listbox" aria-labelledby={id+'-label'} hidden={!open}>
   {options.map(([key,label],index)=><div id={id+'-option-'+index} role="option" key={key} aria-selected={value===key} data-active={index===active||undefined} onPointerMove={()=>setActive(index)} onMouseDown={e=>e.preventDefault()} onClick={()=>choose(index)}><span>{label}</span>{value===key&&<Check size={15} aria-hidden="true"/>}</div>)}
  </div>
  <AuthFieldWarning field={name} message={warning}/>
 </div>;
}

export default function ReportPage({context=null}){
 const lock=useRef(false);
 const initialUsername=normalizeReportUsername(new URLSearchParams(location.search).get("perfil"));
 const [username,setUsername]=useState(!usernameError(initialUsername)||isLegacyUsername(initialUsername)?initialUsername:"");
 const [referenceKey,setReferenceKey]=useState(WHOLE_PROFILE),[contextDropped,setContextDropped]=useState(false),[reporterRole,setReporterRole]=useState("");
 const activeContext=!contextDropped&&context?.username===normalizeReportUsername(username)?context:null;
 useEffect(()=>{const previous=document.title;document.title="Denunciar perfil | DWYA";document.getElementById("auth-title")?.focus({preventScroll:true});return()=>{document.title=previous;};},[]);
 function changeUsername(e){const value=e.target.value;setUsername(value);if(context&&normalizeReportUsername(value)!==context.username){setContextDropped(true);setReferenceKey(WHOLE_PROFILE);}}
 function changeRole(value){setReporterRole(value);clear({target:{name:"reporterRole"}});}
 const [kind,setKind]=useState('signal'),[category,setCategory]=useState(''),[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[done,setDone]=useState(false);
 const {warnings,report,clear}=useAuthWarnings();
 function changeKind(){setKind(value=>value==='signal'?'formal':'signal');clear({target:{name:'reporterName'}});clear({target:{name:'reporterEmail'}});clear({target:{name:'reporterRole'}});setReporterRole('');}
 function changeReason(value){setCategory(value);clear({target:{name:'category'}});}
 async function submit(e){
  e.preventDefault();if(lock.current||done)return;
  const form=e.currentTarget,d=new FormData(form),next={};
  const username=normalizeReportUsername(d.get('username'));
  if(usernameError(username)&&!isLegacyUsername(username))next.username='Informe um nome de usuário válido, com ou sem @. Não preencha com o endereço completo.';
  if(!Object.hasOwn(categories,category))next.category='Selecione um motivo.';
  const description=String(d.get('description')||'').trim();
  if(description.length>800)next.description='Use até 800 caracteres.';
  const payload={username,kind,category,description,...reportReference(activeContext,username,referenceKey)};
  if(kind==='formal'){
   if(!Object.hasOwn(reporterRoles,reporterRole))next.reporterRole='Informe sua relação com o caso.';else payload.reporterRole=reporterRole;
   payload.reporterName=String(d.get('reporterName')||'').trim();payload.reporterEmail=String(d.get('reporterEmail')||'').trim();
   if(!payload.reporterName||payload.reporterName.length>120)next.reporterName='Informe seu nome.';
   if(!payload.reporterEmail||payload.reporterEmail.length>254||!form.elements.reporterEmail?.validity.valid)next.reporterEmail='Informe um e-mail válido.';
  }
  report(form,next);setMessage('');if(Object.keys(next).length)return;
  lock.current=true;setBusy(true);
  try{requireOk(await api('/api/reports',{method:'POST',body:JSON.stringify(payload)}));form.reset();setDone(true);}
  catch(err){setMessage(apiErrorMessage(err));}
  finally{lock.current=false;setBusy(false);}
 }
 return <AuthShell variant="report" title="Denunciar perfil" description="Informe uma preocupação com um perfil do DWYA. Não é necessário criar conta.">
  {done?<div className="report-form"><p role="status">Envio concluído. Este retorno não confirma a existência do perfil, o registro de uma denúncia nem uma violação.</p><a className="secondary-button" href="/">Voltar ao início</a></div>:
  <form onSubmit={submit} onInput={clear} noValidate className="report-form institutional-report" aria-busy={busy}>
   <div className="report-columns">
    <div className="report-field-group"><label>Nome de usuário do perfil<input name="username" type="text" autoComplete="off" autoCapitalize="none" spellCheck={false} placeholder="@usuario" value={username} onChange={changeUsername} required maxLength={41} disabled={busy} {...warningAttributes('username',warnings.username)}/></label><AuthFieldWarning field="username" message={warnings.username}/></div>
    <ReportPicker name="category" options={reasons} label="Motivo" placeholder="Selecione um motivo" required value={category} onChange={changeReason} disabled={busy} warning={warnings.category}/>
   </div>
   {activeContext&&<ReportPicker name="reference" label="Conteúdo a denunciar (opcional)" options={activeContext.items.map(({key,label})=>[key,label])} placeholder="Perfil inteiro" value={referenceKey} onChange={setReferenceKey} disabled={busy}/>}
   {kind==='formal'&&<div id="report-formal-fields">
    <p>Informe seu contato para análise da notificação formal. A identidade e sua relação com o caso são declaradas, não verificadas pelo formulário.</p>
    <ReportPicker name="reporterRole" label="Sua relação com o caso" options={roleOptions} placeholder="Selecione uma opção" value={reporterRole} onChange={changeRole} disabled={busy} required warning={warnings.reporterRole}/>
    <div className="report-columns">
     <div className="report-field-group"><label>Nome<input name="reporterName" required maxLength={120} disabled={busy} {...warningAttributes('reporterName',warnings.reporterName)}/></label><AuthFieldWarning field="reporterName" message={warnings.reporterName}/></div>
     <div className="report-field-group"><label>E-mail<input name="reporterEmail" type="email" required maxLength={254} disabled={busy} {...warningAttributes('reporterEmail',warnings.reporterEmail)}/></label><AuthFieldWarning field="reporterEmail" message={warnings.reporterEmail}/></div>
    </div>
   </div>}
   <label>Relato breve (opcional)<textarea name="description" rows={3} maxLength={800} disabled={busy} {...warningAttributes('description',warnings.description)}/></label><AuthFieldWarning field="description" message={warnings.description}/>
   <p>Não envie imagens íntimas, documentos, dados pessoais de crianças ou cópias de material ilegal.</p>
   <p>O DWYA pode tratar informações técnicas para prevenir abuso. Em situação de risco imediato, procure os serviços públicos competentes. Consulte a <a href="/privacidade">Política de Privacidade</a> e <a href="/termos">Termos</a>.</p>
   {message&&<div role="alert"><p>{message}</p><p>Se não conseguir enviar, consulte as orientações de contato na <a href="/privacidade">Política de Privacidade</a>.</p></div>}
   <div className="report-submit-actions">
    <button type="button" className="report-kind-switch" disabled={busy} aria-expanded={kind==='formal'} aria-controls={kind==='formal'?"report-formal-fields":undefined} onClick={changeKind}>{kind==='signal'?'Enviar notificação formal':'Voltar para sinalização sem identificação'}</button>
    {!busy&&<a className="report-back-link" href="/">Cancelar</a>}<AuthSubmit busy={busy} pendingLabel="Enviando.">Enviar denúncia</AuthSubmit>
   </div>
  </form>}
 </AuthShell>;
}
