import { useRef, useState } from 'react';
import { ArrowRight, CircleAlert, Eye, EyeOff, Loader2 } from 'lucide-react';
import CornerNav from './CornerNav';
import HomeGlow from './HomeGlow';
import './auth-forms.css';

export function AuthShell({ title, description, children, footer, variant }) {
  return (
    <div className={variant==='report'?'auth-screen auth-screen--report':'auth-screen'} data-theme="dark">
      <HomeGlow/>
      <CornerNav href="/">Início</CornerNav>
      <main className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-card">
          <header className="auth-heading">
            <h1 id="auth-title" tabIndex={variant==='report'?-1:undefined}>{title}</h1>
            {description && <p>{description}</p>}
          </header>
          {children}
        </div>
        {footer && <p className="auth-footer">{footer}</p>}
        {variant!=='report'&&<nav className="auth-legal-links" aria-label="Documentos legais"><a href="/privacidade">Privacidade</a><a href="/termos">Termos</a></nav>}
      </main>
    </div>
  );
}

export function AuthFieldWarning({ field, message }) {
  if (!message) return null;
  return <p className="auth-field-warning" id={`auth-${field}-warning`} role="alert">
    <CircleAlert size={13} aria-hidden="true" />{message}
  </p>;
}

export function warningAttributes(field, message) {
  return message ? { 'aria-invalid': true, 'aria-describedby': `auth-${field}-warning` } : {};
}

export function useAuthWarnings() {
  const [warnings, setWarnings] = useState({});
  const focusFrame = useRef(0);
  function report(form, nextWarnings) {
    setWarnings(nextWarnings);
    const first = Object.keys(nextWarnings)[0];
    cancelAnimationFrame(focusFrame.current);
    if (first) focusFrame.current = requestAnimationFrame(() => form.elements.namedItem(first)?.focus());
  }
  function clear(event) {
    const field = event.target.name;
    setWarnings(current => {
      if (!Object.hasOwn(current, field)) return current;
      const next = { ...current };
      delete next[field];
      return next;
    });
  }
  return { warnings, report, clear };
}

export function AuthPending({ message }) {
  return <span className="sr-only" role="status" aria-live="polite" aria-atomic="true">{message || ''}</span>;
}

export function AuthActionError({ message }) {
  return <div className="auth-action-announcer" role="alert" aria-atomic="true">
    {message && <p className="auth-error"><CircleAlert size={16} aria-hidden="true" /><span>{message}</span></p>}
  </div>;
}

export function AuthLoading({ title, message }) {
  return <AuthShell title={title}>
    <div className="auth-loading" role="status">
      <Loader2 className="auth-progress-icon" size={16} aria-hidden="true" />{message}
    </div>
  </AuthShell>;
}

export function AuthPassword({ minLength, autoComplete, disabled, warning, label='Senha', name='password', visibilityLabel='senha' }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="auth-field">
      <label htmlFor={`auth-${name}`}>{label}</label>
      <div className="auth-password">
        <input id={`auth-${name}`} name={name} type={visible ? 'text' : 'password'} autoComplete={autoComplete}
          minLength={minLength} maxLength={256} required disabled={disabled} {...warningAttributes(name, warning)} />
        <button type="button" onClick={() => setVisible(value => !value)}
          aria-label={(visible ? 'Ocultar ' : 'Mostrar ') + visibilityLabel} disabled={disabled}>
          {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
        </button>
      </div>
      <AuthFieldWarning field={name} message={warning} />
    </div>
  );
}

export function AuthSubmit({ busy, disabled=false, pendingLabel, children }) {
  return <button className="auth-submit" type="submit" disabled={busy||disabled}>
    <span>{busy ? pendingLabel : children}</span>
    {busy ? <Loader2 className="auth-progress-icon" size={16} aria-hidden="true" /> : <ArrowRight size={17} aria-hidden="true" />}
  </button>;
}
