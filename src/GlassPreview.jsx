import { ArrowUpRight, Globe2, Instagram, Music2 } from 'lucide-react';
import './glass-preview.css';

export default function GlassPreview({ appearance }) {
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

  return (
    <figure className="glass-preview">
      <figcaption className="glass-preview-caption">Prévia ao vivo</figcaption>
      <div
        className="glass-preview-stage"
        data-theme={isLight ? 'light' : 'dark'}
        aria-hidden="true"
        style={{
          '--preview-bg': isLight ? lightBackground : background,
          '--preview-accent': accent,
          '--glass-alpha': glass / 400,
          '--glass-blur': `${blur}px`,
          '--preview-gradient': gradient / 100,
          '--preview-position': `${bannerDesktop}%`,
          '--preview-mobile-position': `${bannerMobile}%`,
        }}
      >
        {banner && <img className="glass-preview-banner" src={banner} alt="" />}
        <div className={`glass-preview-texture${banner ? ' has-banner' : ''}`} />
        <div className="glass-preview-samples links-grid">
          <div className="social-card glass glass-preview-pill">
            <Globe2 size={18} />
            <span>Meu site</span>
            <ArrowUpRight size={15} className="glass-preview-arrow" />
          </div>
          <div className="social-card glass round-social"><Instagram size={22} /></div>
          <div className="social-card glass round-social"><Music2 size={21} /></div>
        </div>
      </div>
    </figure>
  );
}
