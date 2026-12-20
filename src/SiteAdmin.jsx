import { useEffect, useState } from 'react';
import { ArrowLeft, Settings2, ShieldCheck } from 'lucide-react';
import { api } from './api';
import SettingsSection from './SettingsSection';
import ProfileSidebar from './ProfileSidebar';
import { readEditorTheme, storeEditorTheme } from './editor-theme.js';
import './profile-editor.css';
import './editor-actions.css';
import './editor-light.css';

const sections = [['site', Settings2, 'Configurações do site']];
const stayHere = () => {};

export default function SiteAdmin(){
 const [overview,setOverview]=useState(null),[error,setError]=useState('');
 const [sidebarPinned,setSidebarPinned]=useState(false),[mobileMenuOpen,setMobileMenuOpen]=useState(false);
 const [editorTheme,setEditorTheme]=useState(()=>{try{return readEditorTheme(window.localStorage);}catch{return 'dark';}});
 useEffect(()=>{try{storeEditorTheme(window.localStorage,editorTheme);}catch{}},[editorTheme]);
 useEffect(()=>{
  let active=true;
  api('/api/admin/overview',{cache:'no-store'}).then(data=>{if(active)setOverview(data);}).catch(err=>{
   if(!active)return;
   if(err.status===401){location.replace('/login?next=gerenciar-site');return;}
   setError(err.status===403?'Esta área é exclusiva de administradores do site.':err.message);
  });
  return ()=>{active=false;};
 },[]);
 if(error)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><h1>Acesso à administração</h1><p role="alert">{error}</p><a className="secondary-button" href="/perfil"><ArrowLeft size={16}/>Ir para minhas configurações</a></div>;
 if(!overview)return <div className="loading-screen editor-loading" data-editor-theme={editorTheme}><span className="loader"/>Abrindo a administração…</div>;
 return <div className="admin-layout profile-editor" data-theme={editorTheme} data-editor-theme={editorTheme}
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
    </SettingsSection>
    <p className="info-note"><ShieldCheck size={17}/>As configurações do perfil pessoal ficam em Meu perfil.</p>
   </main>
  </div>
 </div>;
}
