import { ArrowLeft, ArrowRight } from 'lucide-react';
import './corner-nav.css';

export default function CornerNav({ href, align = 'start', children }) {
  const forward = align === 'end';
  return (
    <header className="corner-nav" data-align={align}>
      <a className="corner-nav-link" href={href}>
        {!forward && <ArrowLeft size={16} aria-hidden="true" />}
        <span>{children}</span>
        {forward && <ArrowRight size={16} aria-hidden="true" />}
      </a>
    </header>
  );
}
