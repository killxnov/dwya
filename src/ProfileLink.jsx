import { ArrowRight, ArrowUpRight } from 'lucide-react';
import { SocialIcon } from './icons';
import { safeLinkUrl } from './profile-safety.js';
import './profile-controls.css';

// Keep the shape of legacy links even when their retired brand icon falls back to Link.
const ROUND_ICONS = new Set([
  'instagram', 'github', 'linkedin', 'youtube', 'twitter', 'dribbble',
  'figma', 'music', 'twitch', 'discord', 'spotify', 'applemusic',
]);

export default function ProfileLink({ link, glassEnabled, sample = false }) {
  const variant = link.featured ? 'featured-card' : ROUND_ICONS.has(link.icon) ? 'round-social' : '';
  const className = ['social-card', glassEnabled && 'glass', variant].filter(Boolean).join(' ');
  const content = link.featured ? (
    <div className="featured-copy">
      <span className="featured-eyebrow"><span className="tiny-dot" /> {link.title}<ArrowUpRight size={13} /></span>
      <h2>{link.subtitle}</h2>
      <span className="featured-cta">Explore meu trabalho <ArrowRight size={15} /></span>
    </div>
  ) : (
    <>
      <span className="social-icon"><SocialIcon name={link.icon} custom={link.customIcon} size={sample ? 20 : 24} /></span>
      <div className="social-copy"><h2>{link.title}</h2>{link.subtitle && <p>{link.subtitle}</p>}</div>
      <ArrowUpRight className="card-arrow" size={sample ? 15 : 17} aria-hidden="true" />
    </>
  );

  if (sample) return <div className={className}>{content}</div>;

  const href=safeLinkUrl(link.url);
  if(!href)return null;
  return (
    <a className={className} data-link-name={link.title} href={href} target="_blank"
      rel="noopener noreferrer ugc nofollow" aria-label={`${link.title} (abre em nova aba)`}>
      {content}
    </a>
  );
}
