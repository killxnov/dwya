import React, { Suspense, lazy, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import Profile from './Profile';
import { api } from './api';
import './styles.css';
const Admin=lazy(()=>import('./Admin'));
function App(){
 const [profile,setProfile]=useState(null),[error,setError]=useState('');
 const home=location.pathname==='/',admin=location.pathname==='/admin',preview=location.pathname==='/admin/preview';
 const username=decodeURIComponent(location.pathname.slice(1));
 useEffect(()=>{if(!admin&&!home)api(preview?'/api/admin/profile':`/api/profiles/${encodeURIComponent(username)}`).then(d=>setProfile(d.profile)).catch(e=>setError(e.message));},[admin,preview,home,username]);
 if(home)return <main className="dwya-home"><h1>dwya</h1></main>;
 if(admin)return <Suspense fallback={<div className="loading-screen"><span className="loader"/>Abrindo seu espaço…</div>}><Admin/></Suspense>;
 if(error)return <div className="loading-screen"><h1>Não foi possível abrir o perfil</h1><p>{error}</p><button className="primary-button" onClick={()=>location.reload()}>Tentar novamente</button>{preview&&<a href="/admin">Entrar no painel</a>}</div>;
 if(!profile)return <div className="loading-screen"><span className="loader"/>Preparando boas conexões…</div>;
 return <>{preview&&<div className="preview-banner">Prévia do rascunho · Ainda não publicado <a href="/admin">Voltar ao painel</a></div>}<Profile profile={profile} preview={preview}/></>;
}
createRoot(document.getElementById('root')).render(<React.StrictMode><App/></React.StrictMode>);
