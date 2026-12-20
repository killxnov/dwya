import { useEffect } from 'react';
import { Check, MapPin } from 'lucide-react';
import { getProfileTheme } from './profile-theme.js';
import ProfileLink from './ProfileLink';
import { getProfileButtonFinish } from './profile-button-finish.js';
import Particles from './Particles';
import CornerNav from './CornerNav';


export default function Profile({profile,preview=false}) {
  const a=profile.appearance;
  const buttonFinish=getProfileButtonFinish(a);
  const glassEnabled=buttonFinish==='glass';
  const {mode:activeTheme,background,canvas}=getProfileTheme(a);
  useEffect(()=>{if(!preview) {document.documentElement.dataset.theme=activeTheme;document.title=profile.name;}},[activeTheme,profile.name,preview]);
  const initials=profile.name.split(' ').map(p=>p[0]).slice(0,2).join('');
  const visible=profile.links.filter(l=>l.visible);
  return <div className={`profile-page ${preview?'is-preview':''}`} data-theme={activeTheme} data-profile-surface={buttonFinish} style={{'--profile-canvas':canvas,'--page-bg':background,'--accent':a.accent,'--glass-alpha':a.glass/400,'--glass-blur':`${a.blur}px`,'--banner-position':`${a.bannerDesktop}%`,'--banner-mobile':`${a.bannerMobile}%`,'--gradient':a.gradient/100}}>
    <a className="skip-link" href="#profile-content">Pular para o conteúdo</a>
    <div className="landscape" aria-hidden="true">{a.banner&&<img src={a.banner} alt="" fetchPriority="high"/>}<div className="landscape-shade"/></div>
    <Particles settings={a}/>
    {!preview && <CornerNav href="/">Home</CornerNav>}
    <div className="site-header" aria-hidden="true"/>
    <main id="profile-content" className="profile-content">
      <section className="identity" aria-labelledby="profile-name"><div className="avatar-wrap">{profile.avatar?<img className="avatar" src={profile.avatar} width="100" height="100" alt={`Foto de ${profile.name}`} fetchPriority="high"/>:<div className="avatar avatar-fallback">{initials}</div>}<span className="verified" title="Perfil do proprietário"><Check size={12} strokeWidth={3}/></span></div>
        <div className="profile-handle">@{profile.username}</div><h1 id="profile-name">{profile.name}<span className="name-period">.</span></h1><p className="profile-role">{profile.role}</p><p className="bio">{profile.bio}</p>
        <div className="profile-details">{profile.location&&<span><MapPin size={13}/>{profile.location}</span>}{profile.location&&profile.available&&<i/>}{profile.available&&<span><b className="status-dot"/>{profile.availability}</span>}</div>
      </section>
      <section className="connections" aria-label="Redes sociais e links">
        <div className="links-grid profile-link-grid">{visible.map(link=><ProfileLink key={link.id} link={link} glassEnabled={glassEnabled}/>)}</div>{visible.length===0&&<p className="empty-links">Novas conexões em breve.</p>}
      </section>
      
    </main>
    
  </div>;
}
