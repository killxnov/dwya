import { useState } from 'react';
import { ArrowRight, CircleAlert, Eye, EyeOff, Loader2 } from 'lucide-react';
import CornerNav from './CornerNav';
import HomeGlow from './HomeGlow';
import './auth-forms.css';

export function AuthShell({ title, description, children, footer }) {
  return (
    <div className="auth-screen" data-theme="dark">
      <HomeGlow/>
      <CornerNav href="/">Início</CornerNav>
      <main className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-card">
          <header className="auth-heading">
            <h1 id="auth-title">{title}</h1>
            <p>{description}</p>
          </header>
          {children}
        </div>
        {footer && <p className="auth-footer">{footer}</p>}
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
  function report(form, nextWarnings) {
    setWarnings(nextWarnings);
    const first = Object.keys(nextWarnings)[0];
    if (first) requestAnimationFrame(() => form.elements.namedItem(first)?.focus());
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

export function AuthPassword({ minLength, autoComplete, disabled, warning }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="auth-field">
      <label htmlFor="auth-password">Senha</label>
      <div className="auth-password">
        <input id="auth-password" name="password" type={visible ? 'text' : 'password'} autoComplete={autoComplete}
          minLength={minLength} maxLength={256} required disabled={disabled} {...warningAttributes('password', warning)} />
        <button type="button" onClick={() => setVisible(value => !value)}
          aria-label={visible ? 'Ocultar senha' : 'Mostrar senha'} disabled={disabled}>
          {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
        </button>
      </div>
      <AuthFieldWarning field="password" message={warning} />
    </div>
  );
}

export function AuthSubmit({ busy, pendingLabel, children }) {
  return <button className="auth-submit" type="submit" disabled={busy}>
    <span>{busy ? pendingLabel : children}</span>
    {busy ? <Loader2 className="spin" size={16} aria-hidden="true" /> : <ArrowRight size={17} aria-hidden="true" />}
  </button>;
}
