import { useState } from 'react';
import { ArrowLeft, ArrowRight, Eye, EyeOff, Loader2 } from 'lucide-react';
import './auth-forms.css';

export function AuthShell({ title, description, children, footer }) {
  return (
    <div className="auth-screen" data-theme="dark">
      <header className="auth-top">
        <a className="auth-return" href="/"><ArrowLeft size={16} aria-hidden="true" /> Início</a>
      </header>
      <main className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-card">
          <header className="auth-heading">
            <span className="auth-wordmark">dwya</span>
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

export function AuthPassword({ minLength, autoComplete, disabled, hint }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="auth-field">
      <label htmlFor="auth-password">Senha</label>
      <div className="auth-password">
        <input id="auth-password" name="password" type={visible ? 'text' : 'password'} autoComplete={autoComplete}
          minLength={minLength} maxLength={256} required disabled={disabled} aria-describedby={hint ? 'password-hint' : undefined} />
        <button type="button" onClick={() => setVisible(value => !value)}
          aria-label={visible ? 'Ocultar senha' : 'Mostrar senha'} disabled={disabled}>
          {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
        </button>
      </div>
      {hint && <small id="password-hint">{hint}</small>}
    </div>
  );
}

export function AuthSubmit({ busy, pendingLabel, children }) {
  return <button className="auth-submit" type="submit" disabled={busy}>
    <span>{busy ? pendingLabel : children}</span>
    {busy ? <Loader2 className="spin" size={16} aria-hidden="true" /> : <ArrowRight size={17} aria-hidden="true" />}
  </button>;
}
