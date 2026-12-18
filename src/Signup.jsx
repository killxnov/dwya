import { useEffect, useState } from 'react';
import { ArrowLeft } from 'lucide-react';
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

  return (
    <div className="admin-login" data-theme="dark">
      <div className="login-landscape" />
      <a className="back-link" href="/login"><ArrowLeft size={16} />Voltar para entrar</a>
      <main className="login-card glass">
        <h1>{pendingEmail ? 'Confirme seu e-mail' : 'Criar conta'}</h1>
        {enabled === null ? <p>Verificando cadastro…</p> : enabled ? (
          <>
            <p>{pendingEmail ? 'Se o cadastro pôde ser iniciado, você receberá um código por e-mail.' : 'Escolha seu usuário e confirme o e-mail para começar.'}</p>
            <form onSubmit={submit} aria-busy={busy}>
              {pendingEmail ? (
                <label className="field"><span>Código de confirmação</span><input name="code" inputMode="numeric" autoComplete="one-time-code" minLength={6} maxLength={10} required /></label>
              ) : (
                <>
                  <label className="field"><span>Nome de usuário</span><input name="username" autoComplete="username" autoCapitalize="none" minLength={1} maxLength={14} required /><small>De 1 a 14 caracteres.</small></label>
                  <label className="field"><span>E-mail</span><input name="email" type="email" autoComplete="email" maxLength={254} required /></label>
                  <label className="field"><span>Senha</span><input name="password" type="password" autoComplete="new-password" minLength={8} maxLength={256} required /><small>Pelo menos 8 caracteres.</small></label>
                </>
              )}
              {error && <p className="form-error" role="alert">{error}</p>}
              <button className="primary-button" type="submit" disabled={busy}>{busy ? 'Aguarde…' : pendingEmail ? 'Confirmar e-mail' : 'Criar conta'}</button>
            </form>
          </>
        ) : <p>O cadastro ainda não está disponível.</p>}
        <p>Já tem uma conta? <a href="/login">Entrar</a></p>
      </main>
    </div>
  );
}
