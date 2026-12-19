import ProfileLink from './ProfileLink';
import { getProfileButtonFinish } from './profile-button-finish.js';
import './glass-preview.css';

const SAMPLE_LINKS = [
  { id: 'website', title: 'Meu site', icon: 'globe' },
  { id: 'instagram', title: 'Instagram', icon: 'instagram' },
  { id: 'spotify', title: 'Spotify', icon: 'spotify' },
];

export default function GlassPreview({ appearance, links = [] }) {
  const {
    defaultTheme,
    background,
    lightBackground,
    accent,
    banner,
    bannerDesktop,
    bannerMobile,
    glass,
    blur,
    gradient,
  } = appearance;
  const isLight = defaultTheme === 'light';
  const buttonFinish = getProfileButtonFinish(appearance);
  const glassEnabled = buttonFinish === 'glass';
  const visible = links.filter(link => link.visible);
  const samples = visible.length ? visible : SAMPLE_LINKS;

  return (
    <figure className="glass-preview">
      <figcaption className="glass-preview-caption">
        Prévia ao vivo <span>{glassEnabled ? 'Liquid glass' : buttonFinish === 'metal' ? 'Metal líquido' : 'Acabamento fosco'}</span>
      </figcaption>
      <div
        className="glass-preview-stage"
        data-theme={isLight ? 'light' : 'dark'}
        data-profile-surface={buttonFinish}
        aria-hidden="true"
        style={{
          '--preview-bg': isLight ? lightBackground : background,
          '--accent': accent,
          '--glass-alpha': glass / 400,
          '--glass-blur': `${blur}px`,
          '--preview-gradient': gradient / 100,
          '--preview-position': `${bannerDesktop}%`,
          '--preview-mobile-position': `${bannerMobile}%`,
        }}
      >
        {banner && <img className="glass-preview-banner" src={banner} alt="" />}
        <div className={`glass-preview-texture${banner ? ' has-banner' : ''}`} />
        <div className="links-grid profile-link-grid glass-preview-samples">
          {samples.map(link => <ProfileLink key={link.id} link={link} glassEnabled={glassEnabled} sample />)}
        </div>
      </div>
    </figure>
  );
}
