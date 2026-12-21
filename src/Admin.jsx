import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Check, Circle, CircleAlert, CircleDot, Droplet, Layers, ImagePlus, Link2, Loader2, LogOut, Moon, Palette, Search, ShieldCheck, Slash, Snowflake, Sparkles, Sun, Trash2, Upload, UserRound, X } from 'lucide-react';
import { adminMutation, api } from './api';
import Particles from './Particles';
import useFocusTrap from './useFocusTrap';
import EditorColor from './EditorColor';
import GlassPreview from './GlassPreview';
import { getProfileButtonFinish } from './profile-button-finish.js';
import SettingsSection from './SettingsSection';
import { USERNAME_MAX, usernameError } from './username-rules';
import './profile-editor.css';
import './profile-toast.css';
import './destructive.css';
import EditorActions from './EditorActions';
import { snapshotProfile } from './profile-snapshot.js';
import EditorLinks from './EditorLinks';
import ProfileSidebar from './ProfileSidebar';
import { readEditorTheme, storeEditorTheme } from './editor-theme.js';
import './editor-light.css';
import './editor-light-feedback.css';

function Field({label,help,error,prefix,children,...props}) {
 const detailId=useId();
 const input=<input {...props} aria-invalid={error?true:undefined} aria-describedby={help||error?detailId:undefined}/>;
 return <label className="field">
  <span>{label}</span>
  {children||(prefix?<span className="profile-handle-input"><span className="profile-handle-prefix" aria-hidden="true">{prefix}</span>{input}</span>:input)}
  {(help||error)&&<small id={detailId} className={error?'profile-field-error':undefined}>{error||help}</small>}
 </label>;
}
function Range({label,value,onChange,min=0,max=100,suffix='%'}){return <label className="field range-field"><span>{label}<output>{value}{suffix}</output></span><input aria-label={label} type="range" min={min} max={max} value={value} style={{'--range-progress':`${(value - min) * 100 / (max - min)}%`}} onChange={e=>onChange(Number(e.target.value))}/></label>;}
function Toggle({label,checked,onChange,help}){return <label className="toggle-field"><span>{label}{help&&<small>{help}</small>}</span><input type="checkbox" checked={checked} onChange={e=>onChange(e.target.checked)}/><span className="toggle" aria-hidden="true"/></label>;}
function UploadField({label,value,onChange,kind='banner',onError}){
  const [localError,setLocalError]=useState('');
  const descriptionId=useId();
  const fail=message=>{if(kind==='avatar')setLocalError(message);else onError?.(message);};
  const [busy,setBusy]=useState(false);const input=useRef(null);
  async function upload(e){const file=e.target.files[0];if(!file)return;setLocalError('');if(file.size>4*1024*1024){e.target.value='';fail('A imagem deve ter no máximo 4 MB.');return;}setBusy(true);try{const body=new FormData();body.append('image',file);const data=await adminMutation(`/api/profile-settings/upload?kind=${kind}`,{method:'POST',body});onChange(data.url);}catch(err){fail(err.message);}finally{setBusy(false);e.target.value='';}}
  return <div className={`field ${kind==='avatar'?'profile-avatar-section':''}`}><span>{label}</span><div className={`upload-field ${kind==='avatar'?'avatar-upload':''}`}>{value?<img src={value} alt={`Prévia: ${label}`}/>:<div className="upload-placeholder"><ImagePlus size={26}/></div>}<div className="profile-upload-actions"><button type="button" className="secondary-button" disabled={busy} aria-describedby={localError?descriptionId:undefined} onClick={()=>input.current.click()}>{busy?<Loader2 size={15} className="spin"/>:<Upload size={15}/>} {busy?'Enviando…':value?'Substituir imagem':'Escolher imagem'}</button><small>JPG, PNG, WebP ou AVIF · até 4 MB</small>{value&&<button type="button" className="text-button destructive destructive--quiet" disabled={busy} onClick={()=>{setLocalError('');onChange('');}}><Trash2 size={12}/>Remover</button>}</div><input ref={input} hidden type="file" accept="image/jpeg,image/png,image/webp,image/avif" onChange={upload} aria-label={label}/></div>{localError&&<div id={descriptionId} className="profile-upload-error" role="alert">{localError}</div>}</div>;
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
 const [checking,setChecking]=useState(true),[profile,setProfile]=useState(null),[tab,setTab]=useState('profile'),[error,setError]=useState(''),[notice,setNotice]=useState(null),[busy,setBusy]=useState(false),[savedSnapshot,setSavedSnapshot]=useState(null),[saving,setSaving]=useState(false),[saveError,setSaveError]=useState(''),[fieldIssues,setFieldIssues]=useState({}),[publication,setPublication]=useState({at:null,username:null});
 const saveLock=useRef(false);
 const savedUsername=useRef(null);
 const dirty=profile!==null&&savedSnapshot!==null&&snapshotProfile(profile)!==savedSnapshot;
 const actionsVisible=dirty||saving;
 const [canAdministerSite,setCanAdministerSite]=useState(false);
 const [canDeleteAccount,setCanDeleteAccount]=useState(false),[deleteConfirm,setDeleteConfirm]=useState(false),[deleteError,setDeleteError]=useState('');
 const [logoutConfirm,setLogoutConfirm]=useState(initialLogout),[logoutError,setLogoutError]=useState('');
 const leavingAccount=useRef(false);
 const logoutRef=useFocusTrap(logoutConfirm&&!checking&&!!profile,'[data-logout-trigger], [data-editor-sidebar-menu]','[data-logout-cancel]');
 const dialogOpen=deleteConfirm||logoutConfirm;
 const [sidebarPinned,setSidebarPinned]=useState(false),[mobileMenuOpen,setMobileMenuOpen]=useState(false);
 const [editorTheme,setEditorTheme]=useState(()=>{
  try{return readEditorTheme(window.localStorage);}catch{return 'dark';}
 });
 useEffect(()=>{try{storeEditorTheme(window.localStorage,editorTheme);}catch{}},[editorTheme]);
 const toggleEditorTheme=()=>setEditorTheme(value=>value==='dark'?'light':'dark');
 const workspaceBlocked=dialogOpen||mobileMenuOpen;
 useEffect(()=>{
  const small=window.matchMedia('(max-width: 700px)');
  const reset=()=>{if(!small.matches)setMobileMenuOpen(false);};
  small.addEventListener('change',reset);
  return ()=>small.removeEventListener('change',reset);
 },[]);
 function navigateSection(id){
  if(id===tab)return;
  setTab(id);
  window.scrollTo(0,0);
 }
 useEffect(()=>{
  if(initialLogout && location.pathname.replace(/\/+$/, '')==='/logout') history.replaceState(history.state,'','/perfil');
 },[initialLogout]);
 const deleteRef=useFocusTrap(deleteConfirm,'[data-delete-account-trigger]','[data-delete-cancel]');
 useEffect(()=>{
  let active=true;
  api('/api/profile-settings',{cache:'no-store'}).then(d=>{
   if(!active)return;
   savedUsername.current=d.profile.username;setSavedSnapshot(snapshotProfile(d.profile));setProfile(d.profile);setPublication({at:d.publishedAt,username:d.publishedUsername});setCanDeleteAccount(d.canDeleteAccount===true);setCanAdministerSite(d.canAdministerSite===true);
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
 function clearFeedback(){setNotice(null);setSaveError('');setFieldIssues({});}
 const update=(key,value)=>{setProfile(p=>({...p,[key]:value}));clearFeedback();};
 const appearance=(key,value)=>{setProfile(p=>({...p,appearance:{...p.appearance,[key]:value}}));clearFeedback();};
 const seo=(key,value)=>{setProfile(p=>({...p,seo:{...p.seo,[key]:value}}));clearFeedback();};
 const link=(id,key,value)=>{setProfile(p=>({...p,links:p.links.map(l=>l.id===id?{...l,[key]:value}:l)}));clearFeedback();};
 function move(index,direction){const links=[...profile.links];[links[index],links[index+direction]]=[links[index+direction],links[index]];update('links',links);}
 async function save(){
  if(busy||saveLock.current||!dirty)return;
  const issue=profile.username===savedUsername.current?null:usernameError(profile.username);
  if(issue){
   setFieldIssues({username:issue});setSaveError(issue);
   if(tab!=='profile')setTab('profile');
   requestAnimationFrame(()=>document.getElementById('profile-username')?.focus());
   return;
  }
  saveLock.current=true;setSaving(true);setSaveError('');setFieldIssues({});dismissNotice();
  const submitted=profile;
  const originalFieldTab=tab;
  let draftSaved=false;
  try{
   const draft=await adminMutation('/api/profile-settings',{method:'PUT',body:JSON.stringify(submitted)});
   if(draft?.ok!==true)throw new Error('O servidor não confirmou o salvamento.');
   draftSaved=true;
   const result=await adminMutation('/api/profile-settings/publish',{method:'POST'});
   if(result?.ok!==true)throw new Error('O servidor não confirmou a publicação.');
   const username=submitted.username.trim().toLowerCase();
   savedUsername.current=username;
   setSavedSnapshot(snapshotProfile({...submitted,username}));
   setProfile(current=>current.username===submitted.username?{...current,username}:current);
   setPublication({at:result.updatedAt,username});
   setNotice({kind:'success',title:'Alterações salvas',detail:'As alterações já estão no ar.'});
  }catch(e){
   let reason=e instanceof TypeError?'Confira a conexão e tente novamente.':e.message;
   if(e.status===400||e.status===409){
    const issues={};
    if(e.status===400&&/(^|\s)name:/i.test(reason))issues.name='Informe um nome para o seu perfil.';
    if(e.status===409)issues.username='Este nome de usuário já está em uso.';
    else if(/(^|\s)username:/i.test(reason))issues.username=usernameError(submitted.username) || 'Confira o nome de usuário.';
    if(Object.keys(issues).length){
     setFieldIssues(issues);
     reason=Object.values(issues).join(' ');
     if(originalFieldTab!=='profile')setTab('profile');
     const field=issues.name?'profile-name':'profile-username';
     requestAnimationFrame(()=>document.getElementById(field)?.focus());
    }
   }
   setSaveError(draftSaved?`Rascunho salvo, mas não publicado. ${reason}`:`Não foi possível salvar. ${reason}`);
  }finally{saveLock.current=false;setSaving(false);}
 }
  async function confirmLogout(event){
  event.preventDefault();
  if(busy||saveLock.current)return;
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
  if(busy||saveLock.current||!canDeleteAccount)return;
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
 if(checking)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><span className="loader"/>Verificando sessão…</div>;
 if(!profile)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><h1>Não foi possível abrir suas configurações</h1>{error&&<p role="alert">{error}</p>}<a href="/login">Voltar para entrar</a></div>;
 const tabs=[['profile',UserRound,'Meu perfil'],['links',Link2,'Redes e links'],['appearance',Palette,'Aparência'],['effects',Sparkles,'Efeitos'],['seo',Search,'Compartilhamento'],...(canDeleteAccount?[['account',ShieldCheck,'Conta']]:[])];
 return <div className="admin-layout profile-editor" data-theme={editorTheme} data-editor-theme={editorTheme} data-sidebar-pinned={sidebarPinned||undefined} data-editor-actions={tab!=='account'&&actionsVisible||undefined}>
   <ProfileSidebar tabs={tabs} tab={tab} onTabChange={navigateSection} profile={profile} publication={publication}
     canAdministerSite={canAdministerSite} blocked={dialogOpen||saving}
     editorTheme={editorTheme} onToggleEditorTheme={toggleEditorTheme}
     pinned={sidebarPinned} onTogglePinned={()=>setSidebarPinned(value=>!value)}
     mobileOpen={mobileMenuOpen} onMobileOpenChange={setMobileMenuOpen}
     onLogout={()=>{setMobileMenuOpen(false);setLogoutError('');setLogoutConfirm(true);}}/>
   <div className="admin-workspace" inert={workspaceBlocked}>
   <main className="admin-main" aria-labelledby="editor-section-heading" inert={busy||saving}>
   {tab==='profile'&&<SettingsSection title="Seu perfil" description="Edite suas informações."><section className="editor-card profile-details-editor"><UploadField label="Foto de perfil" kind="avatar" value={profile.avatar} onChange={v=>update('avatar',v)} onError={uploadError}/><div className="form-grid"><Field id="profile-name" label="Nome" error={fieldIssues.name} maxLength={60} value={profile.name} onChange={e=>update('name',e.target.value)}/><Field id="profile-username" label="Nome de usuário" error={fieldIssues.username} prefix="@" maxLength={Math.max(USERNAME_MAX,savedUsername.current?.length||0)} value={profile.username} onChange={e=>update('username',e.target.value)}/></div><Field label="Como você se define?" maxLength={80} value={profile.role} onChange={e=>update('role',e.target.value)} placeholder="Criativo por natureza"/><Field label="Biografia" help={`${profile.bio.length}/240 caracteres`}><textarea maxLength={240} rows={3} value={profile.bio} onChange={e=>update('bio',e.target.value)}/></Field><Field label="Localização" maxLength={80} value={profile.location} onChange={e=>update('location',e.target.value)}/></section></SettingsSection>}
   {tab==='links'&&<EditorLinks links={profile.links} updateLinks={next=>update('links',next)} updateLink={link} moveLink={move} UploadField={UploadField} onUploadError={uploadError}/>}
   {tab==='appearance'&&<SettingsSection title="Aparência" description="Personalize as cores, o fundo e a textura do seu perfil."><section className="editor-card"><h2>Fundo & enquadramento</h2><UploadField label="Imagem de fundo" value={profile.appearance.banner} onChange={v=>appearance('banner',v)} onError={uploadError}/>{profile.appearance.banner&&<><div className="crop-previews"><div><span>Computador</span><img src={profile.appearance.banner} style={{objectPosition:`50% ${profile.appearance.bannerDesktop}%`}} alt="Enquadramento para computador"/></div><div><span>Celular</span><img src={profile.appearance.banner} style={{objectPosition:`50% ${profile.appearance.bannerMobile}%`}} alt="Enquadramento para celular"/></div></div><Range label="Posição vertical · computador" value={profile.appearance.bannerDesktop} onChange={v=>appearance('bannerDesktop',v)}/><Range label="Posição vertical · celular" value={profile.appearance.bannerMobile} onChange={v=>appearance('bannerMobile',v)}/><Range label="Intensidade do gradiente" value={profile.appearance.gradient} onChange={v=>appearance('gradient',v)}/></>}</section><section className="editor-card"><h2>Cor & luz</h2><div className="field"><span id="default-theme-label">Tema do perfil</span><div className="theme-options" role="group" aria-labelledby="default-theme-label">{[['dark','Escuro',Moon],['light','Claro',Sun]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.defaultTheme===id} onClick={()=>appearance('defaultTheme',id)}><Icon size={16} aria-hidden="true"/>{label}</button>)}</div><small>O tema escolhido aqui vale para todos os visitantes depois de salvar.</small></div><div className="profile-accent-field"><EditorColor label="Detalhes" value={profile.appearance.accent} onChange={v=>appearance('accent',v)}/></div></section><section className="editor-card glass-style-section"><h2>Estilo dos botões</h2><div className="field"><span id="profile-finish-label">Acabamento do perfil público</span><div className="theme-options finish-options" role="group" aria-labelledby="profile-finish-label">{[['matte','Fosco',Circle],['glass','Liquid Glass',Layers],['metal','Metal líquido',Droplet]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={getProfileButtonFinish(profile.appearance)===id} onClick={()=>appearance('buttonFinish',id)}><Icon size={16} aria-hidden="true"/><span>{label}</span></button>)}</div>{getProfileButtonFinish(profile.appearance)==='metal'&&<small>Reflexo metálico com visual fixo, sem controles extras.</small>}</div><GlassPreview appearance={profile.appearance} links={profile.links}/>{getProfileButtonFinish(profile.appearance)==='glass'&&<div className="glass-style-ranges"><Range label="Opacidade do vidro" value={profile.appearance.glass} min={8} max={90} onChange={v=>appearance('glass',v)}/><Range label="Desfoque do vidro" value={profile.appearance.blur} max={40} suffix="px" onChange={v=>appearance('blur',v)}/></div>}</section></SettingsSection>}
   {tab==='effects'&&<SettingsSection title="Partículas" description="Detalhes sutis que dão vida ao fundo."><section className="editor-card"><div className="effect-stage"><Particles settings={profile.appearance}/><span>{profile.appearance.effect==='none'?'Escolha um efeito abaixo':'Prévia ao vivo'}</span></div><div className="effect-selector" role="group" aria-label="Tipo de partícula">{[['none','Sem efeito',Circle],['rain','Chuva',Slash],['snow','Neve',Snowflake],['orbs','Esferas',CircleDot]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.effect===id} className={profile.appearance.effect===id?'selected':''} onClick={()=>appearance('effect',id)}><Icon size={23} aria-hidden="true"/><span>{label}</span></button>)}</div>{profile.appearance.effect!=='none'&&<div className="effect-controls">{[['intensity','Quantidade'],['speed','Velocidade'],['size','Tamanho'],['opacity','Opacidade']].map(([key,label])=><Range key={key} label={label} min={1} value={profile.appearance[key]} onChange={v=>appearance(key,v)}/>)}</div>}</section></SettingsSection>}
   {tab==='seo'&&<SettingsSection title="Compartilhamento" description="Defina como seu perfil aparece nas buscas e ao compartilhar."><section className="editor-card"><Field label="Título do site" value={profile.seo.title} maxLength={100} onChange={e=>seo('title',e.target.value)} help={`${profile.seo.title.length}/100 caracteres`}/><Field label="Descrição" help={`${profile.seo.description.length}/200 caracteres`}><textarea value={profile.seo.description} maxLength={200} rows={3} onChange={e=>seo('description',e.target.value)}/></Field><UploadField label="Imagem de compartilhamento" value={profile.seo.image} onChange={v=>seo('image',v)} onError={uploadError}/><p className="field-help">Para uma boa prévia, use uma imagem de 1200 × 630 pixels.</p><div className="seo-preview">{profile.seo.image&&<img src={profile.seo.image} alt="Prévia de compartilhamento"/>}<div><small>{location.hostname}</small><h3>{profile.seo.title}</h3><p>{profile.seo.description}</p></div></div></section></SettingsSection>}
   {tab==='account'&&<SettingsSection title="Sua conta" description="Gerencie sua conta no dwya."><section className="editor-card account-delete-card"><h2>Apagar conta</h2><p>Isso apaga sua conta, o perfil público, o rascunho e as imagens enviadas. Não dá para desfazer.</p><button type="button" className="secondary-button editor-action destructive" data-delete-account-trigger onClick={()=>{setDeleteError('');setDeleteConfirm(true);}}><Trash2 size={16}/>Apagar minha conta</button></section></SettingsSection>}
   {tab!=='account'&&<p className="published-at">{publication.at?`Última publicação: ${new Date(publication.at).toLocaleString('pt-BR')}`:'Seu perfil ainda não foi publicado.'}</p>}
   </main></div>
   {tab!=='account'&&<div inert={workspaceBlocked} hidden={workspaceBlocked}><EditorActions visible={actionsVisible} saving={saving} error={saveError} onSave={save}/></div>}
   {!workspaceBlocked&&<ProfileToast notice={dirty&&notice?.kind==='success'?null:notice} onDismiss={dismissNotice}/>}
   {logoutConfirm&&<div className="modal-backdrop"><div ref={logoutRef} className="confirm-dialog logout-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="logout-title" aria-describedby="logout-description"
     onKeyDown={event=>{if(event.key==='Escape'&&!busy)setLogoutConfirm(false);}}>
     <span className="publish-icon" aria-hidden="true"><LogOut size={22}/></span>
     <h2 id="logout-title">Sair da conta?</h2>
     <p id="logout-description">{dirty?'Suas alterações não salvas serão descartadas ao sair.':'Sua sessão será encerrada neste navegador.'}</p>
     <form onSubmit={confirmLogout} aria-busy={busy}>
      {logoutError&&<p className="form-error" role="alert">{logoutError}</p>}
      <div className="logout-confirm-actions"><button type="button" className="secondary-button" data-logout-cancel disabled={busy} onClick={()=>setLogoutConfirm(false)}>Cancelar</button>
      <button type="submit" className="primary-button editor-action destructive" disabled={busy}>{busy?<Loader2 size={16} className="spin" aria-hidden="true"/>:<LogOut size={16} aria-hidden="true"/>}{busy?'Saindo…':'Sair'}</button></div>
     </form>
    </div></div>}
   {deleteConfirm&&<div className="modal-backdrop"><div ref={deleteRef} className="confirm-dialog delete-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="delete-account-title" aria-describedby="delete-account-warning" onKeyDown={e=>{if(e.key==='Escape'&&!busy)setDeleteConfirm(false);}}><h2 id="delete-account-title">Apagar sua conta?</h2><p id="delete-account-warning">Seu perfil público, rascunho e imagens serão apagados. Essa ação é permanente.</p><form className="delete-confirm-form" onSubmit={deleteAccount} aria-busy={busy}><Field label="Confirme sua senha" type="password" name="password" autoComplete="current-password" maxLength={256} required disabled={busy}/>{deleteError&&<p className="form-error" role="alert">{deleteError}</p>}<div className="delete-confirm-actions"><button type="button" className="secondary-button" data-delete-cancel onClick={()=>setDeleteConfirm(false)} disabled={busy}>Cancelar</button><button type="submit" className="primary-button editor-action destructive" disabled={busy}><Trash2 size={16}/>{busy?'Apagando…':'Apagar conta definitivamente'}</button></div></form></div></div>}
 </div>;
}
