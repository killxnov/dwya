import { ArrowRight, ArrowUpRight } from 'lucide-react';
import { SocialIcon } from './icons';
import './profile-controls.css';
import { safeLinkUrl, linkDestination, safeSocialIcon } from './profile-safety.js';

// Keep the shape of legacy links even when their retired brand icon falls back to Link.
const ROUND_ICONS = new Set([
  'instagram', 'github', 'linkedin', 'youtube', 'twitter', 'dribbble',
  'figma', 'music', 'twitch', 'discord', 'spotify', 'applemusic',
]);

export default function ProfileLink({ link, glassEnabled, sample = false, privateView = false }) {
  const url=safeLinkUrl(link.url),destination=linkDestination(url);
  const icon=sample&&!link.url?link.icon:safeSocialIcon(link.icon,link.url);
  const variant = link.featured ? 'featured-card' : ROUND_ICONS.has(icon) ? 'round-social' : '';
  const className = ['social-card', glassEnabled && 'glass', variant].filter(Boolean).join(' ');
  const content = link.featured ? (
    <div className="featured-copy">
      <span className="featured-eyebrow"><span className="tiny-dot" /> {link.title}<ArrowUpRight size={13} /></span>
      <h2>{link.subtitle}</h2>
      <span className="featured-cta">Explore meu trabalho <ArrowRight size={15} /></span>{destination&&<small className="profile-link-destination">{destination}</small>}
    </div>
  ) : (
    <>
      <span className="social-icon"><SocialIcon name={icon} custom={link.customIcon} privateView={sample||privateView} size={24} /></span>
      <div className="social-copy"><h2>{link.title}</h2>{link.subtitle && <p>{link.subtitle}</p>}{destination&&<small className="profile-link-destination">{destination}</small>}</div>
      <ArrowUpRight className="card-arrow" size={17} aria-hidden="true" />
    </>
  );

  if (sample) return <div className={className}>{content}</div>;
  if(!url)return null;

  return (
    <a className={className} data-link-name={destination} href={url} target="_blank"
      rel="noopener noreferrer ugc nofollow" title={destination} aria-label={`${link.title} — destino: ${destination} (abre em nova aba)`}>
      {content}
    </a>
  );
}
