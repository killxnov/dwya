import { useEffect, useState } from 'react';
import { Moon, Sun, Check, MapPin, ArrowUpRight, ArrowRight } from 'lucide-react';
import { SocialIcon } from './icons';
import Particles from './Particles';
import CornerNav from './CornerNav';
import './profile-controls.css';

export default function Profile({profile,preview=false}) {
  const [theme,setTheme]=useState(()=>{try{return localStorage.getItem('primordial-theme')||profile.appearance.defaultTheme;}catch{return profile.appearance.defaultTheme;}});
  const a=profile.appearance;
  const glassEnabled=a.liquidGlass!==false;
  const activeTheme=preview?a.defaultTheme:theme;
  useEffect(()=>{if(!preview) {document.documentElement.dataset.theme=activeTheme;document.title=profile.name;}},[activeTheme,profile.name,preview]);
  function toggle(){const next=theme==='dark'?'light':'dark';setTheme(next);try{localStorage.setItem('primordial-theme',next);}catch{}}
  const initials=profile.name.split(' ').map(p=>p[0]).slice(0,2).join('');
  const visible=profile.links.filter(l=>l.visible);
  const socialNames=new Set(['instagram','github','linkedin','youtube','twitter','dribbble','figma','music','twitch','discord','spotify','applemusic']);
  return <div className={`profile-page ${preview?'is-preview':''}`} data-theme={activeTheme} data-profile-surface={glassEnabled?'glass':'matte'} style={{'--profile-canvas':activeTheme==='dark'?'#151515':'#f2f2f2','--page-bg':activeTheme==='dark'?a.background:a.lightBackground,'--accent':a.accent,'--glass-alpha':a.glass/400,'--glass-blur':`${a.blur}px`,'--banner-position':`${a.bannerDesktop}%`,'--banner-mobile':`${a.bannerMobile}%`,'--gradient':a.gradient/100}}>
    <a className="skip-link" href="#profile-content">Pular para o conteúdo</a>
    <div className="landscape" aria-hidden="true">{a.banner&&<img src={a.banner} alt="" fetchPriority="high"/>}<div className="landscape-shade"/></div>
    <Particles settings={a}/>
    {!preview && <CornerNav href="/">Home</CornerNav>}
    <div className="site-header"><div className="header-actions"><button className={`icon-button ${glassEnabled?'glass':''}`} onClick={toggle} aria-label={activeTheme==='dark'?'Ativar tema claro':'Ativar tema escuro'} disabled={preview}>{activeTheme==='dark'?<Sun size={18}/>:<Moon size={18}/>}</button></div></div>
    <main id="profile-content" className="profile-content">
      <section className="identity" aria-labelledby="profile-name"><div className="avatar-wrap">{profile.avatar?<img className="avatar" src={profile.avatar} width="100" height="100" alt={`Foto de ${profile.name}`} fetchPriority="high"/>:<div className="avatar avatar-fallback">{initials}</div>}<span className="verified" title="Perfil do proprietário"><Check size={12} strokeWidth={3}/></span></div>
        <div className="profile-handle">@{profile.username}</div><h1 id="profile-name">{profile.name}<span className="name-period">.</span></h1><p className="profile-role">{profile.role}</p><p className="bio">{profile.bio}</p>
        <div className="profile-details">{profile.location&&<span><MapPin size={13}/>{profile.location}</span>}{profile.location&&profile.available&&<i/>}{profile.available&&<span><b className="status-dot"/>{profile.availability}</span>}</div>
      </section>
      <section className="connections" aria-label="Redes sociais e links">
        <div className="links-grid">{visible.map(link=><a data-link-name={link.title} className={`social-card ${glassEnabled?'glass':''} ${link.featured?'featured-card':socialNames.has(link.icon)?'round-social':''}`} key={link.id} href={link.url} target="_blank" rel="noopener noreferrer" aria-label={`${link.title} (abre em nova aba)`}>
          {link.featured?<><div className="featured-copy"><span className="featured-eyebrow"><span className="tiny-dot"/> {link.title}<ArrowUpRight size={13}/></span><h2>{link.subtitle}</h2><span className="featured-cta">Explore meu trabalho <ArrowRight size={15}/></span></div></>:<><span className="social-icon"><SocialIcon name={link.icon} custom={link.customIcon} size={24}/></span><div className="social-copy"><h2>{link.title}</h2><p>{link.subtitle}</p></div><ArrowUpRight className="card-arrow" size={17}/></>}
        </a>)}</div>{visible.length===0&&<p className="empty-links">Novas conexões em breve.</p>}
      </section>
      
    </main>
    
  </div>;
}
