import { useEffect, useState } from 'react';
import { ArrowLeft, Settings2, ShieldCheck } from 'lucide-react';
import { apiErrorMessage } from './api';
import { usePrivateSession } from './usePrivateSession.js';
import PrivateSessionNotice from './PrivateSessionNotice';
import AdminMfa from './AdminMfa';
import ModerationPanel from './ModerationPanel';
import AgeReviewQueue from './AgeReviewQueue';
import SettingsSection from './SettingsSection';
import ProfileSidebar from './ProfileSidebar';
import { readEditorTheme, storeEditorTheme } from './editor-theme.js';
import './profile-editor.css';
import './editor-actions.css';
import './editor-light.css';

const sections = [['site', Settings2, 'Configurações do site']];
const stayHere = () => {};

export default function SiteAdmin(){
 const [overview,setOverview]=useState(null),[error,setError]=useState(''),[mfaRequired,setMfaRequired]=useState(false);
 const session=usePrivateSession({loginPath:'/login?next=gerenciar-site',onInvalid:()=>{setOverview(null);setMfaRequired(false);setError('');}});
 const [sidebarPinned,setSidebarPinned]=useState(false),[mobileMenuOpen,setMobileMenuOpen]=useState(false);
 const [editorTheme,setEditorTheme]=useState(()=>{try{return readEditorTheme(window.localStorage);}catch{return 'dark';}});
 useEffect(()=>{try{storeEditorTheme(window.localStorage,editorTheme);}catch{}},[editorTheme]);
 async function refresh(signal){
  setError('');
  try{
   const data=await session.read('/api/admin/overview',{cache:'no-store',signal});
   if(typeof data.registrationEnabled!=='boolean'||!['cloud','local'].includes(data.projectMode))throw new Error('O servidor não confirmou as informações administrativas.');
   if(!signal?.aborted){setOverview(data);setMfaRequired(false);}
  }catch(err){
   if(signal?.aborted)return;
   if(err.status===401){session.retry();return;}
   if(err.status===403&&err.code==='MFA_REQUIRED'){setOverview(null);setMfaRequired(true);return;}
   setOverview(null);setMfaRequired(false);
   setError(err.status===403?'Esta área é exclusiva de administradores do site.':apiErrorMessage(err));
  }
 }
 useEffect(()=>{if(!session.ready)return;const controller=new AbortController();refresh(controller.signal);return()=>controller.abort();},[session.ready]);
 if(mfaRequired)return <><PrivateSessionNotice session={session}/><div data-private-content inert={session.blocked} className="admin-layout profile-editor" data-theme={editorTheme} data-editor-theme={editorTheme}><main className="admin-main"><AdminMfa session={session} onVerified={async csrf=>{if(await session.acceptNewSession(csrf))await refresh();}} onInvalid={session.retry}/><p className="auth-footer"><a href="/perfil">Voltar ao perfil</a></p></main></div></>;
 if(error)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><h1>Acesso à administração</h1><p role="alert">{error}</p><a className="secondary-button" href="/perfil"><ArrowLeft size={16}/>Ir para minhas configurações</a></div>;
 if(!overview)return <><PrivateSessionNotice session={session}/><div className="loading-screen editor-loading" data-editor-theme={editorTheme}><span className="loader"/>Abrindo a administração…</div></>;
 return <><PrivateSessionNotice session={session}/><div data-private-content inert={session.blocked} className="admin-layout profile-editor" data-theme={editorTheme} data-editor-theme={editorTheme}
  data-sidebar-pinned={sidebarPinned||undefined}>
  <ProfileSidebar siteAdmin tabs={sections} tab="site" onTabChange={stayHere}
   editorTheme={editorTheme} onToggleEditorTheme={()=>setEditorTheme(theme=>theme==='light'?'dark':'light')}
   pinned={sidebarPinned} onTogglePinned={()=>setSidebarPinned(pinned=>!pinned)}
   mobileOpen={mobileMenuOpen} onMobileOpenChange={setMobileMenuOpen}/>
  <div className="admin-workspace" inert={mobileMenuOpen}>
   <main className="admin-main" aria-labelledby="editor-section-heading">
    <SettingsSection title="Visão geral" description="Configurações que se aplicam a todo o dwya.">
    <section className="editor-card"><h2>Cadastro público</h2><p>{overview.registrationEnabled?'Ativo':'Desativado'}</p></section>
    <section className="editor-card"><h2>Modo de operação</h2><p>{overview.projectMode==='cloud'?'Supabase':'Local'}</p></section>
    <ModerationPanel session={session} onFailure={()=>{setOverview(null);setMfaRequired(true);}}/>
    <AgeReviewQueue session={session} onFailure={()=>{setOverview(null);setMfaRequired(true);}}/>
    </SettingsSection>
    <p className="info-note"><ShieldCheck size={17}/>As configurações do perfil pessoal ficam em Meu perfil.</p>
   </main>
  </div>
 </div></>;
}
