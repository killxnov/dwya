import { useEffect, useState } from 'react';
import { MapPin } from 'lucide-react';
import { getProfileTheme } from './profile-theme.js';
import ProfileLink from './ProfileLink';
import ProfileReport from './ProfileReport';
import { getProfileButtonFinish } from './profile-button-finish.js';
import Particles from './Particles';
import CornerNav from './CornerNav';
import { safeImagePath, safeLinkUrl } from './profile-safety.js';
import { publicImageResponsiveAttributes } from './profile-media.js';


export default function Profile({profile,preview=false,mediaVariants}) {
  const a=profile.appearance;
  const [effects,setEffects]=useState(true);
  const buttonFinish=getProfileButtonFinish(a);
  const glassEnabled=buttonFinish==='glass';
  const {mode:activeTheme,background,canvas}=getProfileTheme(a);
  useEffect(()=>{if(!preview) {document.documentElement.dataset.theme=activeTheme;document.title=profile.name;}},[activeTheme,profile.name,preview]);
  const initials=profile.name.split(' ').map(p=>p[0]).slice(0,2).join('');
  const visible=profile.links.filter(l=>l.visible && safeLinkUrl(l.url));
  const banner=safeImagePath(a.banner,preview),avatar=safeImagePath(profile.avatar,preview);
  return <div className={`profile-page ${preview?'is-preview':''}`} data-theme={activeTheme} data-profile-surface={buttonFinish} style={{'--profile-canvas':canvas,'--page-bg':background,'--accent':a.accent,'--glass-alpha':a.glass/400,'--glass-blur':`${a.blur}px`,'--banner-position':`${a.bannerDesktop}%`,'--banner-mobile':`${a.bannerMobile}%`,'--gradient':a.gradient/100}}>
    <a className="skip-link" href="#profile-content">Pular para o conteúdo</a>
    <div className="landscape" aria-hidden="true">{banner&&<img src={banner} {...(!preview?publicImageResponsiveAttributes(profile,mediaVariants,banner,"banner"):{})} alt="" fetchPriority="high"/>}<div className="landscape-shade"/></div>
    <Particles settings={effects?a:{...a,effect:'none'}}/>
    {a.effect!=='none'&&<button type="button" className="profile-effects-toggle" aria-pressed={!effects} onClick={()=>setEffects(v=>!v)}>{effects?'Pausar efeitos':'Retomar efeitos'}</button>}
    {!preview && <CornerNav href="/">Home</CornerNav>}
    <div className="site-header" aria-hidden="true"/>
    <main id="profile-content" className="profile-content" itemScope={!preview||undefined} itemType={!preview?"https://schema.org/ProfilePage":undefined}>
      <section className="identity" aria-labelledby="profile-name" itemProp={!preview?"mainEntity":undefined} itemScope={!preview||undefined} itemType={!preview?"https://schema.org/Person":undefined}><div className="avatar-wrap">{avatar?<img className="avatar" itemProp={!preview?"image":undefined} src={avatar} {...(!preview?publicImageResponsiveAttributes(profile,mediaVariants,avatar,"avatar"):{})} width="100" height="100" alt={`Foto de ${profile.name}`} fetchPriority="high"/>:<div className="avatar avatar-fallback">{initials}</div>}</div>
        <div className="profile-handle" itemProp={!preview?"alternateName":undefined}>@{profile.username}</div><h1 id="profile-name"><span itemProp={!preview?"name":undefined}>{profile.name}</span><span className="name-period">.</span></h1><p className="profile-role">{profile.role}</p><p className="bio" itemProp={!preview?"description":undefined}>{profile.bio}</p>
        <div className="profile-details">{profile.location&&<span><MapPin size={13}/>{profile.location}</span>}{profile.location&&profile.available&&<i/>}{profile.available&&<span><b className="status-dot"/>{profile.availability}</span>}</div>
      </section>
      <section className="connections" aria-label="Redes sociais e links">
        <div className="links-grid profile-link-grid">{visible.map(link=><ProfileLink key={link.id} link={link} glassEnabled={glassEnabled} privateView={preview}/>)}</div>{visible.length===0&&<p className="empty-links">Novas conexões em breve.</p>}
      </section>
      
    <small className="profile-external-note">Links de terceiros são fornecidos pelo proprietário do perfil.</small><nav className="profile-legal-links" aria-label="Documentos legais"><a href="/privacidade">Privacidade</a><a href="/termos">Termos</a>{!preview&&<ProfileReport username={profile.username}/>}</nav></main>
    
  </div>;
}
