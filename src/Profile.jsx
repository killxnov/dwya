import { useEffect, useState } from 'react';
import { Moon, Sun, Share2, Copy, Check, X, MapPin, ArrowUpRight, ArrowRight, Sparkles } from 'lucide-react';
import { SocialIcon } from './icons';
import Particles from './Particles';
import useFocusTrap from './useFocusTrap';

export default function Profile({profile,preview=false}) {
  const [theme,setTheme]=useState(()=>{try{return localStorage.getItem('primordial-theme')||profile.appearance.defaultTheme;}catch{return profile.appearance.defaultTheme;}});
  const [sharing,setSharing]=useState(false), [copied,setCopied]=useState(false), [shareError,setShareError]=useState('');
  const shareRef=useFocusTrap(sharing,'.share-button');
  const a=profile.appearance;
  const activeTheme=preview?a.defaultTheme:theme;
  useEffect(()=>{if(!preview) {document.documentElement.dataset.theme=activeTheme;document.title=profile.seo.title;}},[activeTheme,profile.seo.title,preview]);
  useEffect(()=>{ if(!sharing)return;const close=e=>{if(e.key==='Escape')setSharing(false);};addEventListener('keydown',close);return()=>removeEventListener('keydown',close); },[sharing]);
  function toggle(){const next=theme==='dark'?'light':'dark';setTheme(next);try{localStorage.setItem('primordial-theme',next);}catch{}}
  const url=()=>`${location.origin}/${encodeURIComponent(profile.username)}`;
  async function copy(){ try{await navigator.clipboard.writeText(url());setCopied(true);setTimeout(()=>setCopied(false),2500);}catch{setShareError('Não foi possível copiar. Selecione o endereço abaixo.');} }
  async function share(){if(navigator.share){try{await navigator.share({title:profile.name,text:profile.bio,url:url()});return;}catch(e){if(e.name==='AbortError')return;}}setSharing(true);}
  const initials=profile.name.split(' ').map(p=>p[0]).slice(0,2).join('');
  const visible=profile.links.filter(l=>l.visible);
  const socialNames=new Set(['instagram','github','linkedin','youtube','twitter','dribbble','figma','music','twitch','discord','spotify','applemusic']);
  return <div className={`profile-page ${preview?'is-preview':''}`} data-theme={activeTheme} style={{'--page-bg':activeTheme==='dark'?a.background:a.lightBackground,'--accent':a.accent,'--glass-alpha':a.glass/400,'--glass-blur':`${a.blur}px`,'--banner-position':`${a.bannerDesktop}%`,'--banner-mobile':`${a.bannerMobile}%`,'--gradient':a.gradient/100}}>
    <a className="skip-link" href="#profile-content">Pular para o conteúdo</a>
    <div className="landscape" aria-hidden="true">{a.banner&&<img src={a.banner} alt="" fetchPriority="high"/>}<div className="landscape-shade"/></div>
    <Particles settings={a}/>
    <header className="site-header" inert={sharing}><div className="header-actions"><button className="icon-button glass" onClick={toggle} aria-label={activeTheme==='dark'?'Ativar tema claro':'Ativar tema escuro'} disabled={preview}>{activeTheme==='dark'?<Sun size={18}/>:<Moon size={18}/>}</button><button className="share-button glass" disabled={preview} onClick={share}><Share2 size={16}/><span>Compartilhar</span></button></div></header>
    <main id="profile-content" className="profile-content" inert={sharing}>
      <section className="identity" aria-labelledby="profile-name"><div className="avatar-wrap">{profile.avatar?<img className="avatar" src={profile.avatar} width="100" height="100" alt={`Foto de ${profile.name}`} fetchPriority="high"/>:<div className="avatar avatar-fallback">{initials}</div>}<span className="verified" title="Perfil do proprietário"><Check size={12} strokeWidth={3}/></span></div>
        <div className="profile-handle">@{profile.username}</div><h1 id="profile-name">{profile.name}<span className="name-period">.</span></h1><p className="profile-role">{profile.role}</p><p className="bio">{profile.bio}</p>
        <div className="profile-details">{profile.location&&<span><MapPin size={13}/>{profile.location}</span>}{profile.location&&profile.available&&<i/>}{profile.available&&<span><b className="status-dot"/>{profile.availability}</span>}</div>
      </section>
      <section className="connections" aria-label="Redes sociais e links">
        <div className="links-grid">{visible.map(link=><a data-link-name={link.title} className={`social-card glass ${link.featured?'featured-card':socialNames.has(link.icon)?'round-social':''}`} key={link.id} href={link.url} target="_blank" rel="noopener noreferrer" aria-label={`${link.title} (abre em nova aba)`}>
          {link.featured?<><div className="featured-copy"><span className="featured-eyebrow"><span className="tiny-dot"/> {link.title}<ArrowUpRight size={13}/></span><h2>{link.subtitle}</h2><span className="featured-cta">Explore meu trabalho <ArrowRight size={15}/></span></div></>:<><span className="social-icon"><SocialIcon name={link.icon} custom={link.customIcon} size={24}/></span><div className="social-copy"><h2>{link.title}</h2><p>{link.subtitle}</p></div><ArrowUpRight className="card-arrow" size={17}/></>}
        </a>)}</div>{visible.length===0&&<p className="empty-links">Novas conexões em breve.</p>}
      </section>
      
    </main>
    
    {sharing&&<div className="modal-backdrop" onClick={()=>setSharing(false)}><div ref={shareRef} className="share-dialog glass" role="dialog" aria-modal="true" aria-labelledby="share-title" onClick={e=>e.stopPropagation()} onKeyDown={e=>{if(e.key==='Tab'){const elements=[...e.currentTarget.querySelectorAll('button,input')];const first=elements[0],last=elements.at(-1);if(e.shiftKey&&document.activeElement===first){e.preventDefault();last.focus();}else if(!e.shiftKey&&document.activeElement===last){e.preventDefault();first.focus();}}}}><button autoFocus className="dialog-close icon-button" onClick={()=>{setSharing(false);document.querySelector('.share-button')?.focus();}} aria-label="Fechar"><X size={20}/></button><Share2 size={26}/><h2 id="share-title">Conexões começam aqui.</h2><p>Compartilhe este espaço com alguém.</p><input aria-label="Endereço do perfil" readOnly value={url()} onFocus={e=>e.target.select()}/><button className="primary-button" onClick={copy}>{copied?<Check size={17}/>:<Copy size={17}/>} {copied?'Copiado!':'Copiar endereço'}</button>{shareError&&<p role="alert">{shareError}</p>}</div></div>}
    <span className="sr-only" role="status">{copied?'Endereço copiado para a área de transferência.':shareError}</span>
  </div>;
}
