import { createContext, useContext, useCallback, useEffect, useId, useRef, useState } from 'react';
import { Camera, Check, Circle, CircleAlert, CircleDot, Download, Droplet, Layers, ImagePlus, Link2, Loader2, LogOut, Moon, Palette, Search, ShieldCheck, Slash, Snowflake, Sparkles, Sun, Trash2, Upload, UserRound, X } from 'lucide-react';
import { apiErrorMessage, requireOk } from './api';
import { ownExportJson } from './profile-export-client.js';
import { readProfile, safeImagePath } from './profile-safety.js';
import { announceSessionChange, usePrivateSession } from './usePrivateSession.js';
import PrivateSessionNotice from './PrivateSessionNotice';
import DeletionPendingSettings from './DeletionPendingSettings';
import { OwnerModeration } from './ModerationPanel';
import ProfileMfaGate from './ProfileMfaGate';
import Particles from './Particles';
import useFocusTrap from './useFocusTrap';
import EditorColor from './EditorColor';
import GlassPreview from './GlassPreview';
import {bannerShadowValue} from './banner-shadow.js';
import MediaCropDialog from './MediaCropDialog';
import './editor-layout.css';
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
const UploadContext=createContext(null);
const MEDIA_LIMIT=4*1024*1024;
const MEDIA_MIME=new Set(['image/jpeg','image/png','image/webp','image/avif']);
function UploadField({label,value,onChange,kind='banner',cropKind,visual=false,onError}){
  const tracker=useContext(UploadContext);
  const [localError,setLocalError]=useState(''),[cropFile,setCropFile]=useState(null);
  const descriptionId=useId();
  const fail=message=>{if(visual&&onError)onError(message);else if(kind==='avatar')setLocalError(message);else onError?.(message);};
  const [busy,setBusy]=useState(false);const input=useRef(null),trigger=useRef(null),restore=useRef(null),mounted=useRef(true),releaseEdit=useRef(null);
  function release(){const done=releaseEdit.current;releaseEdit.current=null;done?.();}
  useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;release();};},[]);
  useEffect(()=>{if(tracker?.blocked){setCropFile(null);release();}},[tracker?.blocked]);
  function closeCrop(){setCropFile(null);release();requestAnimationFrame(()=>{const target=restore.current?.isConnected?restore.current:trigger.current;target?.focus({preventScroll:true});});}
  function valid(file){return file&&file.size>0&&file.size<=MEDIA_LIMIT&&MEDIA_MIME.has(file.type);}
  function acquire(){const done=tracker?.beginEdit();if(!done){fail('Conclua a edição de imagem atual.');return false;}releaseEdit.current=done;return true;}
  async function uploadPrepared(file){
   if(!valid(file)){fail('Escolha uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.');return false;}
   const finish=tracker?.begin();if(!finish){fail('Confirme a sessão antes de enviar a imagem.');return false;}
   setBusy(true);setLocalError('');
   try{
    const body=new FormData();body.append('image',file);
    const data=await tracker.mutate('/api/profile-settings/upload?kind='+kind,{method:'POST',body,timeoutMs:30000});
    const url=safeImagePath(data.url,true);if(!url)throw new Error('O servidor não confirmou o endereço da imagem.');
    if(!mounted.current)return false;
    onChange(url);return true;
   }catch(err){if(err.status===401)tracker?.checkSession();if(mounted.current)fail(apiErrorMessage(err));return false;}
   finally{finish();if(mounted.current)setBusy(false);}
  }
  function selectFile(e){
   const control=e.currentTarget,file=control.files?.[0];control.value='';
   if(!file)return;
   setLocalError('');
   if(!valid(file)){fail('Escolha uma imagem JPG, PNG, WebP ou AVIF de até 4 MB.');return;}
   if(cropKind){if(acquire())setCropFile(file);return;}
   void uploadPrepared(file);
  }
  async function applyCrop(file){
   const ok=await uploadPrepared(file);
   if(ok&&mounted.current)closeCrop();
   return ok;
  }
  function openPicker(event){restore.current=event.currentTarget;input.current.click();}
  const disabled=busy||tracker?.blocked||tracker?.pending>0||tracker?.editing||!!cropFile;
  const safe=safeImagePath(value,true),slot=kind==='avatar'?'foto de perfil':'banner';
  const control=<input ref={input} hidden type="file" accept="image/jpeg,image/png,image/webp,image/avif" onChange={selectFile} disabled={disabled} aria-label={label}/>;
  const modal=cropFile&&<MediaCropDialog file={cropFile} kind={cropKind} onCancel={closeCrop} onApply={applyCrop} disabled={tracker?.blocked}/>;
  if(visual)return <div className={'profile-media-slot media-slot-'+kind+(safe?'':' media-slot-empty')} aria-label={label}>
    <div className="media-slot-image">{safe?<img src={safe} alt={label}/>:<div className="media-slot-placeholder" aria-hidden="true">{kind==='avatar'?<UserRound size={34}/>:null}</div>}</div>
    <div className="media-slot-actions" role="group" aria-label={'Editar '+slot}>
      <button ref={trigger} type="button" className={'media-slot-action'+(!safe&&kind==='banner'?' media-slot-add-central':'')} title={safe?'Substituir '+slot:'Adicionar '+slot} aria-label={safe?'Substituir '+slot:'Adicionar '+slot} disabled={disabled} onClick={openPicker}>{busy?<Loader2 size={18} className="spin"/>:<Camera size={!safe&&kind==='banner'?30:18} aria-hidden="true"/>}</button>
      {safe&&<button type="button" className="media-slot-action media-slot-action-danger" title={'Remover '+slot} aria-label={'Remover '+slot} disabled={disabled} onClick={()=>{setLocalError('');onChange('');}}><Trash2 size={17} aria-hidden="true"/></button>}
    </div>
    {control}{modal}
  </div>;
  return <div className={kind==='avatar'?'field profile-avatar-section':'field'}><span>{label}</span><div className={kind==='avatar'?'upload-field avatar-upload':'upload-field'}>{safe?<img src={safe} alt={'Prévia: '+label}/>:<div className="upload-placeholder"><ImagePlus size={26}/></div>}<div className="profile-upload-actions"><div className="profile-upload-buttons"><button ref={trigger} type="button" className="secondary-button" disabled={disabled} aria-describedby={localError?descriptionId:undefined} onClick={openPicker}>{busy?<Loader2 size={15} className="spin"/>:<Upload size={15}/>} {busy?'Enviando.':value?'Substituir imagem':'Escolher imagem'}</button>{value&&<button type="button" className="text-button destructive destructive--quiet" disabled={disabled} onClick={()=>{setLocalError('');onChange('');}}><Trash2 size={12}/>Remover</button>}</div><small>JPG, PNG, WebP ou AVIF, até 4 MB. A imagem pode ficar pública com a publicação do perfil.</small></div>{control}</div>{localError&&<div id={descriptionId} className="profile-upload-error" role="alert">{localError}</div>}{modal}</div>;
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
 const [mfaRequired,setMfaRequired]=useState(false);
 const [appearanceSection,setAppearanceSection]=useState('visual');
 const [publicationAllowed,setPublicationAllowed]=useState(false);
 const [pendingRevision,setPendingRevision]=useState(null);
 const saveLock=useRef(false);
 const uploadLock=useRef(0),[uploadsPending,setUploadsPending]=useState(0);
 const mediaEditLock=useRef(false),[mediaEditing,setMediaEditing]=useState(false);
 const savedUsername=useRef(null);
 const dirty=profile!==null&&savedSnapshot!==null&&snapshotProfile(profile)!==savedSnapshot;
 const canSave=dirty||(publicationAllowed&&pendingRevision!==null);
 const actionsVisible=canSave||saving||uploadsPending>0||mediaEditing;
 const [canAdministerSite,setCanAdministerSite]=useState(false);
 const [canExportAccount,setCanExportAccount]=useState(false),[exportConfirm,setExportConfirm]=useState(false),[exportError,setExportError]=useState('');
 const [canDeleteAccount,setCanDeleteAccount]=useState(false),[deleteConfirm,setDeleteConfirm]=useState(false),[deleteError,setDeleteError]=useState('');
 const [logoutConfirm,setLogoutConfirm]=useState(initialLogout),[logoutError,setLogoutError]=useState('');
 const leavingAccount=useRef(false);
 const clearPrivate=()=>{leavingAccount.current=true;setPublicationAllowed(false);setPendingRevision(null);setMfaRequired(false);setProfile(null);setSavedSnapshot(null);setPublication({at:null,username:null});setNotice(null);setDeleteError('');setLogoutError('');setExportError('');setExportConfirm(false);};
 const session=usePrivateSession({onInvalid:clearPrivate});
 const beginMediaEdit=()=>{if(mediaEditLock.current||uploadLock.current||saveLock.current||busy||session.blocked||session.deletionPending||mfaRequired)return null;mediaEditLock.current=true;setMediaEditing(true);let done=false;return()=>{if(!done){done=true;mediaEditLock.current=false;setMediaEditing(false);}};};
 const beginUpload=()=>{
  if(uploadLock.current||saveLock.current||busy||session.blocked||mfaRequired||session.deletionPending)return null;
  uploadLock.current=1;setUploadsPending(1);
  let finished=false;return ()=>{if(!finished){finished=true;uploadLock.current=0;setUploadsPending(0);}};
 };
 const logoutRef=useFocusTrap(logoutConfirm&&!checking&&(!!profile||mfaRequired),'[data-logout-trigger], [data-editor-sidebar-menu], [data-mfa-logout-trigger]','[data-logout-cancel]');
 const dialogOpen=deleteConfirm||logoutConfirm||exportConfirm;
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
  if(id===tab||mediaEditLock.current||uploadLock.current)return;
  setTab(id);
  window.scrollTo(0,0);
 }
 useEffect(()=>{
  if(initialLogout && location.pathname.replace(/\/+$/, '')==='/logout') history.replaceState(history.state,'','/perfil');
 },[initialLogout]);
 const exportRef=useFocusTrap(exportConfirm,'[data-export-account-trigger]','[data-export-cancel]');
 const deleteRef=useFocusTrap(deleteConfirm,'[data-delete-account-trigger]','[data-delete-cancel]');
 function requestMfa(err){
  if(err?.status!==403||err.code!=='MFA_REQUIRED')return false;
  setMfaRequired(true);setError('');setChecking(false);
  setExportConfirm(false);setDeleteConfirm(false);setMobileMenuOpen(false);
  return true;
 }
 async function loadSettings(signal,preserveDraft=false){
  setError('');
  try{
   const d=await session.read('/api/profile-settings',{cache:'no-store',signal});
   if(signal?.aborted)return;
   const parsed=readProfile(d.profile,{allowPrivate:true});
   if(!parsed)throw new Error('O rascunho recebido não é válido.');
   // A verified step-up never silently overwrites the visible unsaved draft.
   if(!preserveDraft){savedUsername.current=parsed.username;setSavedSnapshot(snapshotProfile(parsed));setProfile(parsed);setPublication({at:d.publishedAt,username:d.publishedUsername});setPendingRevision(d.hasPendingDraft===true&&typeof d.revision==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(d.revision)?d.revision:null);}
   setCanDeleteAccount(d.canDeleteAccount===true);setCanExportAccount(d.canExportAccount===true);setCanAdministerSite(d.canAdministerSite===true);
   setMfaRequired(false);setPublicationAllowed(d.publicationAllowed===true);
  }catch(e){
   if(signal?.aborted)return;
   if(e.status===401){session.retry();return;}
   if(!requestMfa(e))setError(apiErrorMessage(e));
  }finally{if(!signal?.aborted)setChecking(false);}
 }
 useEffect(()=>{
  if(!session.ready||session.deletionPending)return;
  const controller=new AbortController();loadSettings(controller.signal);
  return()=>controller.abort();
 },[session.ready,session.deletionPending]);
 async function profileMutation(url,options){
  try{return await session.mutate(url,options);}
  catch(e){requestMfa(e);throw e;}
 }
 useEffect(()=>{const warn=e=>{if((dirty||uploadLock.current||mediaEditLock.current)&&!leavingAccount.current){e.preventDefault();e.returnValue='';}};addEventListener('beforeunload',warn);return()=>removeEventListener('beforeunload',warn);},[dirty]);
 const dismissNotice=useCallback(()=>setNotice(null),[]);
 const uploadError=detail=>setNotice({kind:'error',title:'Não foi possível enviar a imagem',detail});
 function clearFeedback(){setNotice(null);setSaveError('');setFieldIssues({});}
 const update=(key,value)=>{setProfile(p=>({...p,[key]:value}));clearFeedback();};
 const appearance=(key,value)=>{setProfile(p=>({...p,appearance:{...p.appearance,[key]:value}}));clearFeedback();};
 const changeBanner=value=>{setProfile(p=>({...p,appearance:{...p.appearance,banner:value,...(value?{bannerDesktop:50,bannerMobile:50}:{})}}));clearFeedback();};
 const seo=(key,value)=>{setProfile(p=>({...p,seo:{...p.seo,[key]:value}}));clearFeedback();};
 const link=(id,key,value)=>{setProfile(p=>({...p,links:p.links.map(l=>l.id===id?{...l,[key]:value}:l)}));clearFeedback();};
 function move(index,direction){const links=[...profile.links];[links[index],links[index+direction]]=[links[index+direction],links[index]];update('links',links);}
 async function save(){
  if(busy||saveLock.current||uploadLock.current||mediaEditLock.current||session.blocked||session.deletionPending||mfaRequired||!canSave)return;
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
   const draft=dirty?await profileMutation('/api/profile-settings',{method:'PUT',body:JSON.stringify(submitted)}):{ok:true,revision:pendingRevision};
   if(draft?.ok!==true||typeof draft.revision!=='string'||!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(draft.revision))throw new Error('O servidor não confirmou a revisão salva.');
   draftSaved=true;setPendingRevision(draft.revision);
   if(!publicationAllowed){setSavedSnapshot(snapshotProfile(submitted));setNotice({kind:'success',title:'Rascunho salvo',detail:'Publicacao indisponivel para esta conta.'});return;}
   const result=await profileMutation('/api/profile-settings/publish',{method:'POST',body:JSON.stringify({revision:draft.revision})});
   if(result?.ok!==true)throw new Error('O servidor não confirmou a publicação.');
   const username=submitted.username.trim().toLowerCase();
   savedUsername.current=username;
   setSavedSnapshot(snapshotProfile({...submitted,username}));
   setProfile(current=>current.username===submitted.username?{...current,username}:current);
   setPublication({at:result.updatedAt,username});setPendingRevision(null);
   setNotice({kind:'success',title:'Alterações salvas',detail:'As alterações já estão no ar.'});
  }catch(e){
   if(e.status===401){session.retry();}
   if(e.code==='PUBLICATION_RESTRICTED')setPublicationAllowed(false);
   let reason=e.code==='MFA_REQUIRED'?'Confirme seu autenticador e revise as alterações antes de tentar novamente.':apiErrorMessage(e);
   if(e.code==='DRAFT_CHANGED'){reason='O rascunho mudou em outra aba. Revise e salve novamente para publicar somente suas alterações.';}
   else if(e.status===400||e.status===409){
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
   setSaveError(draftSaved?`Rascunho salvo, mas a publicação não foi confirmada. ${reason}`:`Não foi possível salvar. ${reason}`);
  }finally{saveLock.current=false;setSaving(false);}
 }
  async function confirmLogout(event){
  event.preventDefault();
  if(busy||saveLock.current||uploadLock.current||session.blocked)return;
  setBusy(true);setLogoutError('');
  function goToLogin(){
   leavingAccount.current=true;clearPrivate();announceSessionChange();
   location.replace('/login');
  }
  try{
   const result=await session.mutate('/api/logout',{method:'POST'});
   if(result?.ok!==true)throw new Error('O servidor não confirmou a saída. Tente novamente.');
   goToLogin();
  }catch(err){
   if(err.status===401){goToLogin();return;}
   setLogoutError(apiErrorMessage(err));
   setBusy(false);
  }
 }
 async function exportAccount(event){
  event.preventDefault();
  if(busy||saveLock.current||uploadLock.current||session.blocked||mfaRequired||!canExportAccount)return;
  const form=event.currentTarget,password=new FormData(form).get('password');
  setBusy(true);setExportError('');
  try{
   const data=await profileMutation('/api/profile-settings/export',{method:'POST',body:JSON.stringify({password})});
   const json=ownExportJson(data);
   await session.read('/api/me',{cache:'no-store'});
   const url=URL.createObjectURL(new Blob([json],{type:'application/json'}));
   try{const a=document.createElement('a');a.href=url;a.download='dwya-meus-dados.json';document.body.append(a);a.click();a.remove();}
   finally{setTimeout(()=>URL.revokeObjectURL(url),1000);}
   form.reset();setExportConfirm(false);setNotice({kind:'success',title:'Arquivo preparado',detail:'Guarde seus dados em um local privado.'});
  }catch(err){form.reset();if(err.code==='MFA_REQUIRED')setNotice({kind:'error',title:'Confirme sua autenticação',detail:'Após a verificação, solicite novamente o arquivo.'});else setExportError(apiErrorMessage(err));}
  finally{setBusy(false);}
 }
 async function deleteAccount(event){
  event.preventDefault();
  if(busy||saveLock.current||uploadLock.current||session.blocked||mfaRequired||!canDeleteAccount)return;
  const form=event.currentTarget;
  const password=new FormData(form).get('password');
  setBusy(true);setDeleteError('');
  try{
   requireOk(await session.mutate('/api/profile-settings/account',{method:'DELETE',body:JSON.stringify({password})}));
   leavingAccount.current=true;
   form.reset();clearPrivate();announceSessionChange();location.replace('/login');
  }catch(err){
   form.reset();
   if(err.code==='DELETION_PENDING'){clearPrivate();announceSessionChange();location.replace('/recuperar-senha?exclusao=1');return;}
   if(err.status===401)session.retry();setDeleteError(apiErrorMessage(err));setBusy(false);
  }
 }
 const logoutDialog=logoutConfirm&&<div className="modal-backdrop"><div ref={logoutRef} className="confirm-dialog logout-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="logout-title" aria-describedby="logout-description"
     onKeyDown={event=>{if(event.key==='Escape'&&!busy)setLogoutConfirm(false);}}>
     <span className="publish-icon" aria-hidden="true"><LogOut size={22}/></span>
     <h2 id="logout-title">Sair da conta?</h2>
     <p id="logout-description">{dirty?'Suas alterações não salvas serão descartadas ao sair.':'Sua sessão será encerrada neste navegador.'}</p>
     <form onSubmit={confirmLogout} aria-busy={busy}>
      {logoutError&&<p className="form-error" role="alert">{logoutError}</p>}
      <div className="logout-confirm-actions"><button type="button" className="secondary-button" data-logout-cancel disabled={busy||uploadsPending>0} onClick={()=>setLogoutConfirm(false)}>Cancelar</button>
      <button type="submit" className="primary-button editor-action destructive" disabled={busy||uploadsPending>0}>{busy?<Loader2 size={16} className="spin" aria-hidden="true"/>:<LogOut size={16} aria-hidden="true"/>}{busy?'Saindo…':'Sair'}</button></div>
     </form>
    </div></div>;
 if(session.ready&&session.deletionPending)return <DeletionPendingSettings session={session} theme={editorTheme}/>;
 if(mfaRequired)return <ProfileMfaGate session={session} theme={editorTheme} dirty={dirty} error={error} dialog={logoutDialog} onVerified={async csrf=>{if(await session.acceptNewSession(csrf))await loadSettings(undefined,!!profile);}}>
  <button type="button" className="secondary-button" data-mfa-logout-trigger disabled={session.blocked||busy} onClick={()=>{setLogoutError('');setLogoutConfirm(true);}}>Sair da conta</button>
 </ProfileMfaGate>;
 if(checking)return <><PrivateSessionNotice session={session}/><div className="loading-screen editor-loading" data-editor-theme={editorTheme}><span className="loader"/>Verificando sessão…</div></>;
 if(!profile)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><h1>Não foi possível abrir suas configurações</h1>{error&&<p role="alert">{error}</p>}<a href="/login">Voltar para entrar</a></div>;
 const normalizedUsername=profile.username.trim().toLowerCase();
 const currentPublishedUsername=typeof publication.username==='string'&&publication.username.trim()?publication.username.trim().toLowerCase():null;
 // A saved draft is not the login identity. Without a known published username, avoid inferring a rename.
 const pendingUsernameRename=Boolean(currentPublishedUsername&&normalizedUsername&&currentPublishedUsername!==normalizedUsername&&!usernameError(profile.username));
 const usernamePublishHelp=pendingUsernameRename?(publicationAllowed?'Ao publicar, o novo nome de usuário também será usado para entrar. Seu e-mail continua válido.':'Salvar o rascunho não altera seu acesso. Quando publicar, o novo nome de usuário também será usado para entrar. Seu e-mail continua válido.'):undefined;
 const tabs=[['profile',UserRound,'Meu perfil'],['links',Link2,'Redes e links'],['appearance',Palette,'Personalização'],...((canDeleteAccount||canExportAccount)?[['account',ShieldCheck,'Conta']]:[])];
 return <><PrivateSessionNotice session={session}/><UploadContext.Provider value={{begin:beginUpload,beginEdit:beginMediaEdit,editing:mediaEditing,pending:uploadsPending,checkSession:session.retry,mutate:profileMutation,blocked:session.blocked||session.deletionPending||mfaRequired}}><div data-private-content inert={session.blocked} className="admin-layout profile-editor" data-theme={editorTheme} data-editor-theme={editorTheme} data-sidebar-pinned={sidebarPinned||undefined} data-editor-actions={tab!=='account'&&actionsVisible||undefined}>
   <ProfileSidebar tabs={tabs} tab={tab} onTabChange={navigateSection} profile={profile} publication={publication}
     canAdministerSite={canAdministerSite} blocked={dialogOpen||saving||uploadsPending>0||mediaEditing||session.blocked}
     editorTheme={editorTheme} onToggleEditorTheme={toggleEditorTheme}
     pinned={sidebarPinned} onTogglePinned={()=>setSidebarPinned(value=>!value)}
     mobileOpen={mobileMenuOpen} onMobileOpenChange={setMobileMenuOpen}
     onLogout={()=>{setMobileMenuOpen(false);setLogoutError('');setLogoutConfirm(true);}}/>
   <div className="admin-workspace" inert={workspaceBlocked}>
   <main className="admin-main" aria-labelledby="editor-section-heading" inert={busy||saving}>
   {!publicationAllowed&&tab!=='account'&&<section className="editor-card"><h2>Publicação indisponível</h2><p>Você pode salvar as alterações como rascunho, sem publicar.</p></section>}
   {tab==='profile'&&<SettingsSection title="Meu perfil" compact><section className="editor-card profile-details-editor"><div className="profile-media-composer" data-theme={profile.appearance.defaultTheme} style={{'--media-banner-position':profile.appearance.bannerDesktop+'%','--media-banner-mobile':profile.appearance.bannerMobile+'%','--gradient':bannerShadowValue(profile.appearance.gradient)/100}} aria-label="Imagens do perfil">
      <UploadField visual label="Banner" kind="banner" cropKind="banner" value={profile.appearance.banner} onChange={changeBanner} onError={uploadError}/>
      <UploadField visual label="Foto de perfil" kind="avatar" cropKind="avatar" value={profile.avatar} onChange={v=>update('avatar',v)} onError={uploadError}/>
     </div>
     <h2 className="profile-about-heading">Sobre</h2><div className="form-grid"><Field id="profile-name" label="Nome" error={fieldIssues.name} maxLength={60} value={profile.name} onChange={e=>update('name',e.target.value)}/><Field id="profile-username" label="Nome de usuário" help={usernamePublishHelp} error={fieldIssues.username} prefix="@" maxLength={Math.max(USERNAME_MAX,savedUsername.current?.length||0)} value={profile.username} onChange={e=>update('username',e.target.value)}/></div><Field label="Como você se define?" maxLength={80} value={profile.role} onChange={e=>update('role',e.target.value)} placeholder="Criativo por natureza"/><Field label="Biografia" help={`${profile.bio.length}/240 caracteres`}><textarea maxLength={240} rows={3} value={profile.bio} onChange={e=>update('bio',e.target.value)}/></Field><Field label="Localização" maxLength={80} value={profile.location} onChange={e=>update('location',e.target.value)}/></section>{canDeleteAccount&&<section className="editor-card account-delete-card"><h2>Deletar conta</h2><p>Isso apaga sua conta, o perfil público, o rascunho e as imagens enviadas. Não dá para desfazer.</p><button type="button" className="secondary-button editor-action destructive" data-delete-account-trigger disabled={busy||saving||uploadsPending>0||mediaEditing||session.blocked||mfaRequired} onClick={()=>{setDeleteError('');setDeleteConfirm(true);}}><Trash2 size={16}/>Deletar conta</button></section>}</SettingsSection>}
   {tab==='links'&&<EditorLinks links={profile.links} updateLinks={next=>update('links',next)} updateLink={link} moveLink={move} UploadField={UploadField} onUploadError={uploadError}/>}
   {tab==='appearance'&&<SettingsSection title="Personalização" compact>
     <nav className="editor-subsections" aria-label="Seções de personalização">{[['visual','Aparência'],['effects','Efeitos'],['sharing','Compartilhamento']].map(([id,label])=><button key={id} type="button" aria-current={appearanceSection===id?'page':undefined} disabled={uploadsPending>0||mediaEditing} onClick={()=>setAppearanceSection(id)}>{label}</button>)}</nav>
   {appearanceSection==='visual'&&<><section className="editor-card"><h2>Cor e tema</h2><div className="field"><span id="default-theme-label">Tema do perfil</span><div className="theme-options" role="group" aria-labelledby="default-theme-label">{[['dark','Escuro',Moon],['light','Claro',Sun]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.defaultTheme===id} onClick={()=>appearance('defaultTheme',id)}><Icon size={16} aria-hidden="true"/>{label}</button>)}</div><small>O tema escolhido aqui vale para todos os visitantes depois de salvar.</small></div><div className="profile-accent-field"><EditorColor label="Detalhes" value={profile.appearance.accent} onChange={v=>appearance('accent',v)}/></div></section><section className="editor-card glass-style-section"><h2>Estilo dos botões</h2><div className="field"><span id="profile-finish-label">Acabamento do perfil público</span><div className="theme-options finish-options" role="group" aria-labelledby="profile-finish-label">{[['matte','Fosco',Circle],['glass','Liquid Glass',Layers],['metal','Metal líquido',Droplet]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={getProfileButtonFinish(profile.appearance)===id} onClick={()=>appearance('buttonFinish',id)}><Icon size={16} aria-hidden="true"/><span>{label}</span></button>)}</div>{getProfileButtonFinish(profile.appearance)==='metal'&&<small>Reflexo metálico com visual fixo, sem controles extras.</small>}</div><GlassPreview appearance={profile.appearance} links={profile.links}/>{getProfileButtonFinish(profile.appearance)==='glass'&&<div className="glass-style-ranges"><Range label="Opacidade do vidro" value={profile.appearance.glass} min={8} max={90} onChange={v=>appearance('glass',v)}/><Range label="Desfoque do vidro" value={profile.appearance.blur} max={40} suffix="px" onChange={v=>appearance('blur',v)}/></div>}</section></>}
   {appearanceSection==='effects'&&<><section className="editor-card"><h2>Partículas</h2><div className="effect-stage"><Particles settings={profile.appearance}/><span>{profile.appearance.effect==='none'?'Escolha um efeito abaixo':'Prévia ao vivo'}</span></div><div className="effect-selector" role="group" aria-label="Tipo de partícula">{[['none','Sem efeito',Circle],['rain','Chuva',Slash],['snow','Neve',Snowflake],['orbs','Esferas',CircleDot]].map(([id,label,Icon])=><button key={id} type="button" aria-pressed={profile.appearance.effect===id} className={profile.appearance.effect===id?'selected':''} onClick={()=>appearance('effect',id)}><Icon size={23} aria-hidden="true"/><span>{label}</span></button>)}</div>{profile.appearance.effect!=='none'&&<div className="effect-controls">{[['intensity','Quantidade'],['speed','Velocidade'],['size','Tamanho'],['opacity','Opacidade']].map(([key,label])=><Range key={key} label={label} min={1} value={profile.appearance[key]} onChange={v=>appearance(key,v)}/>)}</div>}</section></>}
   {appearanceSection==='sharing'&&<><section className="editor-card"><h2>Como o perfil aparece nos compartilhamentos</h2><Field label="Título do site" value={profile.seo.title} maxLength={100} onChange={e=>seo('title',e.target.value)} help={`${profile.seo.title.length}/100 caracteres`}/><Field label="Descrição" help={`${profile.seo.description.length}/200 caracteres`}><textarea value={profile.seo.description} maxLength={200} rows={3} onChange={e=>seo('description',e.target.value)}/></Field><UploadField label="Imagem de compartilhamento" kind="seo" value={profile.seo.image} onChange={v=>seo('image',v)} onError={uploadError}/><p className="field-help">Para uma boa prévia, use uma imagem de 1200 × 630 pixels.</p><div className="seo-preview">{profile.seo.image&&<img src={profile.seo.image} alt="Prévia de compartilhamento"/>}<div><small>{location.hostname}</small><h3>{profile.seo.title}</h3><p>{profile.seo.description}</p></div></div></section></>}
   </SettingsSection>}
   {tab==='account'&&<SettingsSection title="Sua conta" description="Gerencie sua conta no dwya."><OwnerModeration read={session.read} mutate={profileMutation} disabled={busy||saving||session.blocked}/>{canExportAccount&&<section className="editor-card account-delete-card"><h2>Seus dados</h2><p>Baixe uma cópia dos dados da sua conta, do rascunho e do perfil publicado. As imagens não são incluídas no arquivo.</p><button type="button" className="secondary-button editor-action" data-export-account-trigger onClick={()=>{setExportError('');setExportConfirm(true);}}><Download size={16}/>Baixar meus dados</button></section>}</SettingsSection>}
   {tab!=='account'&&<p className="published-at">{publication.at?`Última publicação: ${new Date(publication.at).toLocaleString('pt-BR')}`:'Seu perfil ainda não foi publicado.'}</p>}
   </main></div>
   {tab!=='account'&&<div inert={workspaceBlocked} hidden={workspaceBlocked}><EditorActions publicationAllowed={publicationAllowed} visible={actionsVisible} saving={saving} uploading={uploadsPending>0} editingMedia={mediaEditing} error={saveError} onSave={save}/></div>}
   {!workspaceBlocked&&<ProfileToast notice={dirty&&notice?.kind==='success'?null:notice} onDismiss={dismissNotice}/>}
   {logoutDialog}
   {exportConfirm&&<div className="modal-backdrop"><div ref={exportRef} className="confirm-dialog delete-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="export-account-title" aria-describedby="export-account-description" onKeyDown={e=>{if(e.key==='Escape'&&!busy)setExportConfirm(false);}}><h2 id="export-account-title">Baixar seus dados?</h2><p id="export-account-description">Confirme a senha atual para baixar um arquivo JSON. O arquivo pode conter informações privadas; não compartilhe sem revisar.</p><form className="delete-confirm-form" onSubmit={exportAccount} aria-busy={busy}><Field label="Confirme sua senha" type="password" name="password" autoComplete="current-password" maxLength={256} required disabled={busy}/>{exportError&&<p className="form-error" role="alert">{exportError}</p>}<div className="delete-confirm-actions"><button type="button" className="secondary-button" data-export-cancel onClick={()=>setExportConfirm(false)} disabled={busy}>Cancelar</button><button type="submit" className="primary-button editor-action" disabled={busy||uploadsPending>0}>{busy?<Loader2 size={16} className="spin" aria-hidden="true"/>:<Download size={16} aria-hidden="true"/>}{busy?'Preparando.':'Baixar arquivo'}</button></div></form></div></div>}
   {deleteConfirm&&<div className="modal-backdrop"><div ref={deleteRef} className="confirm-dialog delete-confirm-dialog" role="dialog" aria-modal="true" aria-labelledby="delete-account-title" aria-describedby="delete-account-warning" onKeyDown={e=>{if(e.key==='Escape'&&!busy)setDeleteConfirm(false);}}><h2 id="delete-account-title">Apagar sua conta?</h2><p id="delete-account-warning">Seu perfil público, rascunho e imagens serão apagados. Essa ação é permanente.</p><form className="delete-confirm-form" onSubmit={deleteAccount} aria-busy={busy}><Field label="Confirme sua senha" type="password" name="password" autoComplete="current-password" maxLength={256} required disabled={busy}/>{deleteError&&<p className="form-error" role="alert">{deleteError}</p>}<div className="delete-confirm-actions"><button type="button" className="secondary-button" data-delete-cancel onClick={()=>setDeleteConfirm(false)} disabled={busy}>Cancelar</button><button type="submit" className="primary-button editor-action destructive" disabled={busy||uploadsPending>0}><Trash2 size={16}/>{busy?'Apagando…':'Apagar conta definitivamente'}</button></div></form></div></div>}
 </div></UploadContext.Provider></>;
}
