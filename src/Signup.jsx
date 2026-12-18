import { useEffect, useState } from 'react';
import { AuthPassword, AuthShell, AuthSubmit } from './AuthShell';
import { api } from './api';

export default function Signup() {
  const [enabled, setEnabled] = useState(null);
  const [pendingEmail, setPendingEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => {
    let active = true;
    api('/api/auth/options').then(data => { if (active) setEnabled(data.registration === true); })
      .catch(() => { if (active) setEnabled(false); });
    return () => { active = false; };
  }, []);

  async function submit(event) {
    event.preventDefault();
    if (busy || !enabled) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    setError('');
    try {
      if (pendingEmail) {
        await api('/api/auth/verify', { method: 'POST', body: JSON.stringify({ email: pendingEmail, code: data.get('code') }) });
        form.reset();
        location.replace('/login?confirmed=1');
      } else {
        const email = data.get('email');
        await api('/api/auth/register', { method: 'POST', body: JSON.stringify({ email, username: data.get('username'), password: data.get('password') }) });
        form.reset();
        setPendingEmail(email);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const title = pendingEmail ? 'Confirme seu e-mail' : 'Criar conta';
  const description = enabled === null ? 'Verificando se o cadastro está disponível…' : !enabled
    ? 'O cadastro ainda não está disponível.'
    : pendingEmail ? 'Se o cadastro foi iniciado, você receberá o código por e-mail.' : 'Escolha seu nome de usuário para começar.';

  return (
    <AuthShell title={title} description={description}
      footer={<>Já tem uma conta? <a href="/login">Entrar</a></>}>
      {enabled && (
        <form className="auth-form" onSubmit={submit} aria-busy={busy}>
          {pendingEmail ? (
            <div className="auth-field">
              <label htmlFor="auth-code">Código de confirmação</label>
              <input id="auth-code" className="auth-code" name="code" inputMode="numeric" autoComplete="one-time-code"
                minLength={6} maxLength={10} required disabled={busy} />
            </div>
          ) : (
            <>
              <div className="auth-field">
                <label htmlFor="auth-username">Nome de usuário</label>
                <input id="auth-username" name="username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                  minLength={1} maxLength={14} required disabled={busy} aria-describedby="username-hint" />
                <small id="username-hint">De 1 a 14 caracteres.</small>
              </div>
              <div className="auth-field">
                <label htmlFor="auth-email">E-mail</label>
                <input id="auth-email" name="email" type="email" autoComplete="email" autoCapitalize="none"
                  maxLength={254} required disabled={busy} />
              </div>
              <AuthPassword autoComplete="new-password" minLength={8} hint="Pelo menos 8 caracteres." disabled={busy} />
            </>
          )}
          {error && <p className="auth-error" role="alert">{error}</p>}
          <AuthSubmit busy={busy} pendingLabel="Aguarde…">{pendingEmail ? 'Confirmar e-mail' : 'Criar conta'}</AuthSubmit>
        </form>
      )}
    </AuthShell>
  );
}
