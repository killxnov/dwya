import { useCallback, useEffect, useRef, useState } from 'react';
import { ArrowDown, ArrowRight, ArrowUp, Check, ChevronRight, Circle, CircleAlert, CircleDot, Droplet, Layers, Eye, EyeOff, ExternalLink, ImagePlus, Link2, Loader2, LogOut, Moon, Palette, Plus, Save, Search, Settings2, ShieldCheck, Slash, Snowflake, Sparkles, Sun, Trash2, Upload, UserRound, X } from 'lucide-react';
import { adminMutation, api } from './api';
import { iconMap, iconLabels, SocialIcon } from './icons';
import Profile from './Profile';
import Particles from './Particles';
import useFocusTrap from './useFocusTrap';
import EditorColor from './EditorColor';
import GlassPreview from './GlassPreview';
import { getProfileButtonFinish } from './profile-button-finish.js';
import './profile-editor.css';
import './profile-toast.css';

function Field({label,help,children,...props}) {return <label className="field"><span>{label}</span>{children||<input {...props}/>} {help&&<small>{help}</small>}</label>;}
function Range({label,value,onChange,min=0,max=100,suffix='%'}){return <label className="field range-field"><span>{label}<output>{value}{suffix}</output></span><input aria-label={label} type="range" min={min} max={max} value={value} style={{'--range-progress':`${(value - min) * 100 / (max - min)}%`}} onChange={e=>onChange(Number(e.target.value))}/></label>;}
function Toggle({label,checked,onChange,help}){return <label className="toggle-field"><span>{label}{help&&<small>{help}</small>}</span><input type="checkbox" checked={checked} onChange={e=>onChange(e.target.checked)}/><span className="toggle" aria-hidden="true"/></label>;}
function UploadField({label,value,onChange,kind='banner',onError}){
  const [busy,setBusy]=useState(false);const input=useRef(null);
  async function upload(e){const file=e.target.files[0];if(!file)return;if(file.size>4*1024*1024){onError('A imagem deve ter no máximo 4 MB.');return;}setBusy(true);try{const body=new FormData();body.append('image',file);const data=await adminMutation(`/api/profile-settings/upload?kind=${kind}`,{method:'POST',body});onChange(data.url);}catch(err){onError(err.message);}finally{setBusy(false);e.target.value='';}}
  return <div className="field"><span>{label}</span><div className={`upload-field ${kind==='avatar'?'avatar-upload':''}`}>{value?<img src={value} alt={`Prévia: ${label}`}/>:<div className="upload-placeholder"><ImagePlus size={26}/></div>}<div><button type="button" className="secondary-button" disabled={busy} onClick={()=>input.current.click()}>{busy?<Loader2 size={15} className="spin"/>:<Upload size={15}/>} {busy?'Enviando…':value?'Substituir imagem':'Escolher imagem'}</button><small>JPG, PNG, WebP ou AVIF · até 4 MB</small>{value&&<button type="button" className="text-button danger" onClick={()=>onChange('')}><Trash2 size={12}/>Remover</button>}</div><input ref={input} hidden type="file" accept="image/jpeg,image/png,image/webp,image/avif" onChange={upload} aria-label={label}/></div></div>;
}

function ProfileToast({ notice, onDismiss, passive }) {
 const [hovered,setHovered]=useState(null),[focused,setFocused]=useState(null);
 useEffect(()=>{
  if(!notice||notice.kind!=='success'||hovered===notice||focused===notice)return;
  const timer=setTimeout(onDismiss,6000);
  return ()=>clearTimeout(timer);
 },[notice,onDismiss,hovered,focused]);
 const Icon=notice?.kind==='error'?CircleAlert:Check;
 return <div className="profile-toast-slot" aria-hidden={passive||undefined}
   onMouseEnter={()=>setHovered(notice)} onMouseLeave={()=>setHovered(null)}
   onFocus={()=>setFocused(notice)} onBlur={event=>{if(!event.currentTarget.contains(event.relatedTarget))setFocused(null);}}>
  <div role={notice?.kind==='error'&&!passive?'alert':'status'} aria-atomic="true">
   {notice&&<div className="profile-toast" data-kind={notice.kind}>
    <span className="profile-toast-icon" aria-hidden="true"><Icon size={18}/></span>
    <div className="profile-toast-copy"><strong>{notice.title}</strong><span>{notice.detail}</span></div>
   </div>}
  </div>
  {notice&&!passive&&<button type="button" className="profile-toast-close" aria-label="Dispensar aviso" onClick={onDismiss}><X size={16} aria-hidden="true"/></button>}
 </div>;
}

export default function ProfileSettings({ initialLogout = false }){
 const [checking,setChecking]=useState(true),[profile,setProfile]=useState(null),[tab,setTab]=useState('profile'),[error,setError]=useState(''),[notice,setNotice]=useState(null),[busy,setBusy]=useState(false),[dirty,setDirty]=useState(false),[preview,setPreview]=useState(false),[publishConfirm,setPublishConfirm]=useState(false),[publication,setPublication]=useState({at:null,username:null});
 const previewRef=useFocusTrap(preview,'[data-preview-trigger]'),publishRef=useFocusTrap(publishConfirm,'[data-publish-trigger]');
 const [canAdministerSite,setCanAdministerSite]=useState(false);
 const [canDeleteAccount,setCanDeleteAccount]=useState(false),[deleteConfirm,setDeleteConfirm]=useState(false),[deleteError,setDeleteError]=useState('');
 const [logoutConfirm,setLogoutConfirm]=useState(initialLogout),[logoutError,setLogoutError]=useState('');
 const leavingAccount=useRef(false);
 const logoutRef=useFocusTrap(logoutConfirm&&!checking&&!!profile,'[data-logout-trigger]','[data-logout-cancel]');
 const dialogOpen=preview||publishConfirm||deleteConfirm||logoutConfirm;
 useEffect(()=>{
  if(initialLogout && location.pathname.replace(/\/+$/, '')==='/logout') history.replaceState(history.state,'','/perfil');
 },[initialLogout]);
 const deleteRef=useFocusTrap(deleteConfirm,'[data-delete-account-trigger]','[data-delete-cancel]');
 useEffect(()=>{
  let active=true;
  api('/api/profile-settings',{cache:'no-store'}).then(d=>{
   if(!active)return;
   setProfile(d.profile);setPublication({at:d.publishedAt,username:d.publishedUsername});setCanDeleteAccount(d.canDeleteAccount===true);setCanAdministerSite(d.canAdministerSite===true);
  }).catch(e=>{
   if(!active)return;
   if(e.status===401){location.replace('/login');return;}
   setError(e.message);
  }).finally(()=>{if(active)setChecking(false);});
  return ()=>{active=false;};
 },[]);
 useEffect(()=>{const warn=e=>{if(dirty&&!leavingAccount.current){e.preventDefault();e.returnValue='';}};addEventListener('beforeunload',warn);return()=>removeEventListener('beforeunload',warn);},[dirty]);
 const dismissNotice=useCallback(()=>setNotice(null),[]);
 const uploadError=detail=>setNotice({kind:'error',title:'Não foi possível enviar a imagem',detail});
 const update=(key,value)=>{setProfile(p=>({...p,[key]:value}));setDirty(true);};
 const appearance=(key,value)=>{setProfile(p=>({...p,appearance:{...p.appearance,[key]:value}}));setDirty(true);};
 const seo=(key,value)=>{setProfile(p=>({...p,seo:{...p.seo,[key]:value}}));setDirty(true);};
 const link=(id,key,value)=>{setProfile(p=>({...p,links:p.links.map(l=>l.id===id?{...l,[key]:value}:l)}));setDirty(true);};
 function move(index,direction){const links=[...profile.links];[links[index],links[index+direction]]=[links[index+direction],links[index]];update('links',links);}
 async function save(){
  if(busy)return;
  setBusy(true);dismissNotice();
  let draftSaved=false;
  try{
   const draft=await adminMutation('/api/profile-settings',{method:'PUT',body:JSON.stringify(profile)});
   if(draft?.ok!==true)throw new Error('O servidor não confirmou o salvamento.');
   draftSaved=true;
   const result=await adminMutation('/api/profile-settings/publish',{method:'POST'});
   if(result?.ok!==true)throw new Error('O servidor não confirmou a publicação.');
   const username=profile.username.trim().toLowerCase();
   setProfile(current=>({...current,username}));
   setPublication({at:result.updatedAt,username});
   setDirty(false);
   setPublishConfirm(false);
   setNotice({kind:'success',title:'Perfil salvo',detail:'As alterações já estão no ar.'});
  }catch(e){
   const reason=e instanceof TypeError?'Confira a conexão e tente novamente.':e.message;
   setNotice({
    kind:'error',
    title:draftSaved?'Não foi possível publicar':'Não foi possível salvar',
    detail:draftSaved?`Rascunho salvo. ${reason}`:reason
   });
  }finally{setBusy(false);}
 }
 async function confirmLogout(event){
  event.preventDefault();
  if(busy)return;
  setBusy(true);setLogoutError('');
  function goToLogin(){
   leavingAccount.current=true;
   location.replace('/login');
  }
  try{
   const result=await adminMutation('/api/logout',{method:'POST'});
   if(result?.ok!==true)throw new Error('O servidor não confirmou a saída. Tente novamente.');
   goToLogin();
  }catch(err){
   if(err.status===401){goToLogin();return;}
   setLogoutError(err instanceof TypeError?'Confira a conexão e tente novamente.':err.message);
   setBusy(false);
  }
 }
 async function deleteAccount(event){
  event.preventDefault();
  if(busy||!canDeleteAccount)return;
  const form=event.currentTarget;
  const password=new FormData(form).get('password');
  setBusy(true);setDeleteError('');
  try{
   await adminMutation('/api/profile-settings/account',{method:'DELETE',body:JSON.stringify({password})});
   leavingAccount.current=true;
   form.reset();location.replace('/login?deleted=1');
  }catch(err){
   form.reset();setDeleteError(err.message);setBusy(false);
  }
 }
 if(checking)return <div className="loading-screen"><span className="loader"/>Verificando sessão…</div>;
 if(!profile)return <div className="loading-screen"><h1>Não foi possível abrir suas configurações</h1>{error&&<p role="alert">{error}</p>}<a href="/login">Voltar para entrar</a></div>;
 const tabs=[['profile',UserRound,'Meu perfil'],['links',Link2,'Redes e links'],['appearance',Palette,'Aparência'],['effects',Sparkles,'Efeitos'],['seo',Search,'Compartilhamento'],...(canDeleteAccount?[['account',ShieldCheck,'Conta']]:[])];
 return <div className="admin-layout profile-editor" data-theme="dark">
   <aside className="admin-sidebar" inert={dialogOpen}><div className="sidebar-caption">Meu espaço</div><nav aria-label="Seções do painel">{tabs.map(([id,Icon,title])=><button key={id} className={tab===id?'active':''} aria-current={tab===id?'page':undefined} onClick={()=>setTab(id)}><Icon size={18}/>{title}{tab===id&&<ChevronRight size={14}/>}</button>)}</nav><div className="sidebar-bottom">{canAdministerSite&&<a href="/admin"><Settings2 size={16}/><span>Administração do site</span><ArrowRight className="nav-direction" size={13} aria-hidden="true"/></a>}{publication.username&&<a href={`/${encodeURIComponent(publication.username)}`} target="_blank" rel="noopener noreferrer"><ExternalLink size={16}/><span>Abrir meu perfil</span><ArrowRight className="nav-direction" size={13} aria-hidden="true"/></a>}<button type="button" data-logout-trigger aria-label="Sair da conta" aria-haspopup="dialog" onClick={()=>{setLogoutError('');setLogoutConfirm(true);}}><LogOut size={16} aria-hidden="true"/><span>Sair da conta</span><ArrowRight className="nav-direction" size={13} aria-hidden="true"/></button></div></aside>
   <div className="admin-workspace" inert={dialogOpen}><header className="admin-header"><div><span className="eyebrow">CONFIGURAÇÕES DO PERFIL</span><h1>{tabs.find(t=>t[0]===tab)[2]}</h1></div>{tab!=='account'&&<div className="admin-header-actions"><span className={`save-status ${dirty?'unsaved':''}`}><span/>{dirty?'Alterações não salvas':'Tudo salvo'}</span><button aria-label="Prévia" data-preview-trigger className="secondary-button" onClick={()=>setPreview(true)}><Eye size={16}/><span>Prévia</span></button><button data-publish-trigger className="primary-button editor-action" disabled={busy} onClick={()=>{dismissNotice();setPublishConfirm(true);}}><Save size={16}/>Salvar</button></div>}</header>
   <main className="admin-main" inert={busy}>
   {tab==='profile'&&<><div className="section-intro"><h2>Seu perfil</h2><p>Edite suas informações.</p></div><section className="editor-card"><UploadField label="Foto de perfil" kind="avatar" value={profile.avatar} onChange={v=>update('avatar',v)} onError={uploadError}/><div className="form-grid"><Field label="Nome" maxLength={60} value={profile.name} onChange={e=>update('name',e.target.value)}/><Field label="Nome de usuário" maxLength={40} value={profile.username} onChange={e=>update('username',e.target.value)} help="Sem @, espaços ou acentos."/></div><Field label="Como você se define?" maxLength={80} value={profile.role} onChange={e=>update('role',e.target.value)} placeholder="Criativo por natureza"/><Field label="Biografia" help={`${profile.bio.length}/240 caracteres`}><textarea maxLength={240} rows={3} value={profile.bio} onChange={e=>update('bio',e.target.value)}/></Field><Field label="Localização" maxLength={80} value={profile.location} onChange={e=>update('location',e.target.value)}/><Toggle label="Mostrar status de disponibilidade" checked={profile.available} onChange={v=>update('available',v)}/>{profile.available&&<Field label="Mensagem de status" maxLength={60} value={profile.availability} onChange={e=>update('availability',e.target.value)}/>}</section></>}
   {tab==='links'&&<><div className="section-intro with-action"><div><h2>Redes e links</h2><p>Organize, destaque ou oculte os links do seu perfil.</p></div><button className="secondary-button" disabled={profile.links.length>=30} onClick={()=>update('links',[...profile.links,{id:crypto.randomUUID(),title:'Novo link',subtitle:'',url:'https://',icon:'link',customIcon:'',visible:true,featured:false}])}><Plus size={16}/>Adicionar link</button></div><div className="link-editors">{profile.links.map((l,i)=><section className={`editor-card link-editor ${!l.visible?'hidden-link':''}`} key={l.id}><div className="link-editor-heading"><SocialIcon name={l.icon} custom={l.customIcon} size={20}/><h3>{l.title}</h3><div><button className="icon-button" disabled={i===0} onClick={()=>move(i,-1)} aria-label={`Mover ${l.title} para cima`}><ArrowUp size={16}/></button><button className="icon-button" disabled={i===profile.links.length-1} onClick={()=>move(i,1)} aria-label={`Mover ${l.title} para baixo`}><ArrowDown size={16}/></button><button className="icon-button" onClick={()=>link(l.id,'visible',!l.visible)} aria-label={`${l.visible?'Ocultar':'Mostrar'} ${l.title}`} aria-pressed={!l.visible}>{l.visible?<Eye size={16}/>:<EyeOff size={16}/>}</button><button className="icon-button danger" onClick={()=>update('links',profile.links.filter(item=>item.id!==l.id))} aria-label={`Excluir ${l.title}`}><Trash2 size={16}/></button></div></div><div className="form-grid"><Field label="Nome do link" value={l.title} maxLength={60} onChange={e=>link(l.id,'title',e.target.value)}/><Field label="Descrição curta" maxLength={100} value={l.subtitle} onChange={e=>link(l.id,'subtitle',e.target.value)}/></div><Field label="Endereço" type="url" value={l.url} onChange={e=>link(l.id,'url',e.target.value)} placeholder="https://…"/><div className="field"><span>Ícone</span><div className="icon-picker" role="group" aria-label={`Ícone de ${l.title}`}>{Object.keys(iconMap).map(icon=><button key={icon} title={iconLabels[icon]||icon} aria-label={iconLabels[icon]||icon} aria-pressed={l.icon===icon&&!l.customIcon} className={l.icon===icon&&!l.customIcon?'selected':''} onClick={()=>{link(l.id,'icon',icon);link(l.id,'customIcon','');}}><SocialIcon name={icon} size={19}/></button>)}</div></div><details><summary>Ícone personalizado</summary><UploadField label="Imagem do ícone" kind="icon" value={l.customIcon} onChange={v=>link(l.id,'customIcon',v)} onError={uploadError}/></details><Toggle label="Exibir como cartão em destaque" checked={l.featured} onChange={v=>link(l.id,'featured',v)}/></section>)}</div>{profile.links.length===0&&<div className="editor-card empty-links">Seu próximo destino começa com um link. Clique em “Adicionar link”.</div>}</>}
   {tab==='appearance'&&<><div className="section-intro"><h2>Aparência</h2><p>Personalize as cores, o fundo e a textura do seu perfil.</p></div><section className="editor-card"><h3>Fundo & enquadramento</h3><UploadField label="Imagem de fundo" value={profile.appearance.banner} onChange={v=>appearance('banner',v)} onError={uploadError}/>{profile.appearance.banner&&<><div className="crop-previews"><div><span>Computador</span><img src={profile.appearance.banner} style={{objectPosition:`50% ${profile.appearance.bannerDesktop}%`}} alt="Enquadramento para computador"/></div><div><span>Celular</span><img src={profile.appearance.banner} style={{objectPosition:`50% ${profile.appearance.bannerMobile}%`}} alt="Enquadramento para celular"/></div></div><Range label="Posição vertical · computador" value={profile.appearance.bannerDesktop} onChange={v=>appearance('bannerDesktop',v)}/><Range label="Posição vertical · celular" value={profile.appearance.bannerMobile} onChange={v=>appearance('bannerMobile',v)}/><Range label="Intensidade do gradiente" value={profile.appearance.gradient} onChange={v=>appearance('gradient',v)}/></>}</section><section className="editor-card"><h3>Cor & luz</h3><div className="field"><span id="default-theme-label">Tema padrão</span><div className="theme-options" role="group" aria-labelledby="default-theme-label">{[['dark','Escuro',Moon],['light','Claro',Sun]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.defaultTheme===id} onClick={()=>appearance('defaultTheme',id)}><Icon size={16} aria-hidden="true"/>{label}</button>)}</div><small>A preferência salva pelo visitante tem prioridade sobre o tema padrão.</small></div><div className="color-fields">{[['background','Fundo escuro'],['lightBackground','Fundo claro'],['accent','Detalhes']].map(([key,label])=><EditorColor key={key} label={label} value={profile.appearance[key]} onChange={v=>appearance(key,v)}/>)}</div></section><section className="editor-card glass-style-section"><h3>Estilo dos botões</h3><div className="field"><span id="profile-finish-label">Acabamento do perfil público</span><div className="theme-options finish-options" role="group" aria-labelledby="profile-finish-label">{[['matte','Fosco',Circle],['glass','Liquid Glass',Layers],['metal','Metal líquido',Droplet]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={getProfileButtonFinish(profile.appearance)===id} onClick={()=>appearance('buttonFinish',id)}><Icon size={16} aria-hidden="true"/><span>{label}</span></button>)}</div>{getProfileButtonFinish(profile.appearance)==='metal'&&<small>Reflexo metálico com visual fixo, sem controles extras.</small>}</div><GlassPreview appearance={profile.appearance} links={profile.links}/>{getProfileButtonFinish(profile.appearance)==='glass'&&<div className="glass-style-ranges"><Range label="Opacidade do vidro" value={profile.appearance.glass} min={8} max={90} onChange={v=>appearance('glass',v)}/><Range label="Desfoque do vidro" value={profile.appearance.blur} max={40} suffix="px" onChange={v=>appearance('blur',v)}/></div>}</section></>}
   {tab==='effects'&&<><div className="section-intro"><h2>Partículas</h2><p>Detalhes sutis que dão vida ao fundo.</p></div><section className="editor-card"><div className="effect-stage"><Particles settings={profile.appearance}/><span>{profile.appearance.effect==='none'?'Escolha um efeito abaixo':'Prévia ao vivo'}</span></div><div className="effect-selector" role="group" aria-label="Tipo de partícula">{[['none','Sem efeito',Circle],['rain','Chuva',Slash],['snow','Neve',Snowflake],['orbs','Esferas',CircleDot]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.effect===id} className={profile.appearance.effect===id?'selected':''} onClick={()=>appearance('effect',id)}><Icon size={23} aria-hidden="true"/><span>{label}</span></button>)}</div>{profile.appearance.effect!=='none'&&<div className="effect-controls">{[['intensity','Quantidade'],['speed','Velocidade'],['size','Tamanho'],['opacity','Opacidade']].map(([key,label])=><Range key={key} label={label} min={1} value={profile.appearance[key]} onChange={v=>appearance(key,v)}/>)}</div>}</section></>}
   {tab==='seo'&&<><div className="section-intro"><h2>Compartilhamento</h2><p>Defina como seu perfil aparece nas buscas e ao compartilhar.</p></div><section className="editor-card"><Field label="Título do site" value={profile.seo.title} maxLength={100} onChange={e=>seo('title',e.target.value)} help={`${profile.seo.title.length}/100 caracteres`}/><Field label="Descrição" help={`${profile.seo.description.length}/200 caracteres`}><textarea value={profile.seo.description} maxLength={200} rows={3} onChange={e=>seo('description',e.target.value)}/></Field><UploadField label="Imagem de compartilhamento" value={profile.seo.image} onChange={v=>seo('image',v)} onError={uploadError}/><p className="field-help">Para uma boa prévia, use uma imagem de 1200 × 630 pixels.</p><div className="seo-preview">{profile.seo.image&&<img src={profile.seo.image} alt="Prévia de compartilhamento"/>}<div><small>{location.hostname}</small><h3>{profile.seo.title}</h3><p>{profile.seo.description}</p></div></div></section></>}
   {tab==='account'&&<><div className="section-intro"><h2>Sua conta</h2><p>Gerencie sua conta no dwya.</p></div><section className="editor-card account-delete-card"><h3>Apagar conta</h3><p>Isso apaga sua conta, o perfil público, o rascunho e as imagens enviadas. Não dá para desfazer.</p><button type="button" className="secondary-button editor-action editor-action-danger" data-delete-account-trigger onClick={()=>{setDeleteError('');setDeleteConfirm(true);}}><Trash2 size={16}/>Apagar minha conta</button></section></>}
   {tab!=='account'&&<p className="published-at">{publication.at?`Última publicação: ${new Date(publication.at).toLocaleString('pt-BR')}`:'Seu perfil ainda não foi publicado.'}</p>}
   </main></div>
   {preview&&<div ref={previewRef} className="preview-overlay" role="dialog" aria-modal="true" aria-label="Prévia do perfil" onKeyDown={e=>{if(e.key==='Escape')setPreview(false);}}><div className="preview-toolbar"><span><Eye size={16}/>Prévia · Alterações ainda não publicadas</span><button autoFocus className="secondary-button" onClick={()=>setPreview(false)}><X size={16}/>Fechar prévia</button></div><div className="preview-scroll"><Profile profile={profile} preview/></div></div>}
   {publishConfirm&&<div className="modal-backdrop"><div ref={publishRef} className="confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="publish-title" onKeyDown={e=>{if(e.key==='Escape'&&!busy){dismissNotice();setPublishConfirm(false);}}}><span className="publish-icon"><ArrowUp size={24}/></span><h2 id="publish-title">Salvar alterações?</h2><p>Ao salvar, as alterações ficam visíveis no seu perfil público.</p><div className="publish-confirm-actions"><button autoFocus className="secondary-button" onClick={()=>{dismissNotice();setPublishConfirm(false);}} disabled={busy}>Continuar editando</button><button className="primary-button editor-action" disabled={busy} onClick={save}>{busy?<Loader2 className="spin" size={16}/>:<Check size={16}/>}Salvar</button></div><span className="sr-only" role="alert">{notice?.kind==='error'?notice.title+'. '+notice.detail:''}</span></div></div>}
   {!preview&&!deleteConfirm&&!logoutConfirm&&<ProfileToast notice={notice} passive={publishConfirm} onDismiss={dismissNotice}/>}
   {logoutConfirm&&<div className="modal-backdrop"><div ref={logoutRef} className="confirm-dialog logout-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="logout-title" aria-describedby="logout-description"
     onKeyDown={event=>{if(event.key==='Escape'&&!busy)setLogoutConfirm(false);}}>
     <span className="publish-icon" aria-hidden="true"><LogOut size={22}/></span>
     <h2 id="logout-title">Sair da conta?</h2>
     <p id="logout-description">{dirty?'Suas alterações não salvas serão descartadas ao sair.':'Sua sessão será encerrada neste navegador.'}</p>
     <form onSubmit={confirmLogout} aria-busy={busy}>
      {logoutError&&<p className="form-error" role="alert">{logoutError}</p>}
      <div className="logout-confirm-actions"><button type="button" className="secondary-button" data-logout-cancel disabled={busy} onClick={()=>setLogoutConfirm(false)}>Cancelar</button>
      <button type="submit" className="primary-button editor-action editor-action-danger" disabled={busy}>{busy?<Loader2 size={16} className="spin" aria-hidden="true"/>:<LogOut size={16} aria-hidden="true"/>}{busy?'Saindo…':'Sair'}</button></div>
     </form>
    </div></div>}
   {deleteConfirm&&<div className="modal-backdrop"><div ref={deleteRef} className="confirm-dialog delete-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="delete-account-title" aria-describedby="delete-account-warning" onKeyDown={e=>{if(e.key==='Escape'&&!busy)setDeleteConfirm(false);}}><h2 id="delete-account-title">Apagar sua conta?</h2><p id="delete-account-warning">Seu perfil público, rascunho e imagens serão apagados. Essa ação é permanente.</p><form className="delete-confirm-form" onSubmit={deleteAccount} aria-busy={busy}><Field label="Confirme sua senha" type="password" name="password" autoComplete="current-password" maxLength={256} required disabled={busy}/>{deleteError&&<p className="form-error" role="alert">{deleteError}</p>}<div className="delete-confirm-actions"><button type="button" className="secondary-button" data-delete-cancel onClick={()=>setDeleteConfirm(false)} disabled={busy}>Cancelar</button><button type="submit" className="primary-button editor-action editor-action-danger" disabled={busy}><Trash2 size={16}/>{busy?'Apagando…':'Apagar conta definitivamente'}</button></div></form></div></div>}
 </div>;
}
