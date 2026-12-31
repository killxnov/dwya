import ProfileLink from './ProfileLink';
import { getProfileButtonFinish } from './profile-button-finish.js';
import { getProfileTheme } from './profile-theme.js';
import { bannerShadowValue } from './banner-shadow.js';
import './glass-preview.css';
import { safeImagePath, safeLinkUrl } from './profile-safety.js';

export default function GlassPreview({ appearance, links = [] }) {
  const {
    accent,
    banner,
    bannerDesktop,
    bannerMobile,
    glass,
    blur,
    gradient,
  } = appearance;
  const {mode,background,canvas} = getProfileTheme(appearance);
  const buttonFinish = getProfileButtonFinish(appearance);
  const glassEnabled = buttonFinish === 'glass';
  const samples = links.filter(link => link.visible && safeLinkUrl(link.url));

  return (
    <figure className="glass-preview">
      <figcaption className="glass-preview-caption">
        Prévia ao vivo <span>{glassEnabled ? 'Liquid glass' : buttonFinish === 'metal' ? 'Metal líquido' : 'Acabamento fosco'}</span>
      </figcaption>
      <div
        className="glass-preview-stage"
        data-theme={mode}
        data-profile-surface={buttonFinish}
        aria-hidden="true"
        style={{
          '--preview-bg': background,
          '--page-bg': background,
          '--profile-canvas':canvas,
          '--accent': accent,
          '--glass-alpha': glass / 400,
          '--glass-blur': `${blur}px`,
          '--gradient': bannerShadowValue(gradient) / 100,

          '--preview-position': `${bannerDesktop}%`,
          '--preview-mobile-position': `${bannerMobile}%`,
        }}
      >
        {safeImagePath(banner,true) && <img className="glass-preview-banner" src={safeImagePath(banner,true)} alt="" />}
        {safeImagePath(banner,true)&&<div className="glass-preview-shade landscape-shade" />}
        <div className="links-grid profile-link-grid glass-preview-samples">
          {samples.map(link => <ProfileLink key={link.id} link={link} glassEnabled={glassEnabled} sample />)}{samples.length===0&&<p className="empty-links">Adicione um link visível para ver o acabamento.</p>}
        </div>
      </div>
    </figure>
  );
}
