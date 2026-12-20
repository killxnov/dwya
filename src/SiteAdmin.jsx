import { useEffect, useState } from 'react';
import { ArrowLeft, Settings2, ShieldCheck } from 'lucide-react';
import { api } from './api';

export default function SiteAdmin(){
 const [overview,setOverview]=useState(null),[error,setError]=useState('');
 useEffect(()=>{
  let active=true;
  api('/api/admin/overview',{cache:'no-store'}).then(data=>{if(active)setOverview(data);}).catch(err=>{
   if(!active)return;
   if(err.status===401){location.replace('/login?next=gerenciar-site');return;}
   setError(err.status===403?'Esta área é exclusiva de administradores do site.':err.message);
  });
  return ()=>{active=false;};
 },[]);
 if(error)return <div className="loading-screen"><h1>Acesso à administração</h1><p role="alert">{error}</p><a className="secondary-button" href="/perfil"><ArrowLeft size={16}/>Ir para minhas configurações</a></div>;
 if(!overview)return <div className="loading-screen"><span className="loader"/>Abrindo a administração…</div>;
 return <div className="admin-layout" data-theme="dark">
  <aside className="admin-sidebar">
   <div className="sidebar-caption">Administração</div>
   <nav aria-label="Seções administrativas"><button type="button" className="active" aria-current="page"><Settings2 size={18}/>Configurações do site</button></nav>
   <div className="sidebar-bottom"><a href="/perfil">Meu perfil</a><a href="/logout">Sair da conta</a></div>
  </aside>
  <div className="admin-workspace">
   <header className="admin-header"><div><span className="eyebrow">ADMINISTRAÇÃO DO SITE</span><h1>Configurações do site</h1></div></header>
   <main className="admin-main">
    <div className="section-intro"><h2>Visão geral</h2><p>Configurações que se aplicam a todo o dwya.</p></div>
    <section className="editor-card"><h3>Cadastro público</h3><p>{overview.registrationEnabled?'Ativo':'Desativado'}</p></section>
    <section className="editor-card"><h3>Modo de operação</h3><p>{overview.projectMode==='cloud'?'Supabase':'Local'}</p></section>
    <p className="info-note"><ShieldCheck size={17}/>As configurações do perfil pessoal ficam em Meu perfil.</p>
   </main>
  </div>
 </div>;
}
