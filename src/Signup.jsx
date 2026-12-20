import { useEffect, useRef, useState } from 'react';
import { AuthActionError, AuthLoading, AuthPending, AuthFieldWarning, AuthPassword, AuthShell, AuthSubmit, useAuthWarnings, warningAttributes } from './AuthShell';
import { api } from './api';

export default function Signup() {
  const [enabled, setEnabled] = useState(null);
  const [optionsFailed, setOptionsFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const sending = useRef(false);
  const [pendingEmail, setPendingEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const { warnings, report, clear } = useAuthWarnings();
  useEffect(() => {
    let active = true;
    api('/api/auth/options').then(data => { if (active) setEnabled(data.registration === true); })
      .catch(() => { if (active) { setOptionsFailed(true); setEnabled(false); } });
    return () => { active = false; };
  }, [attempt]);

  async function submit(event) {
    event.preventDefault();
    if (sending.current || !enabled) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const username = String(data.get('username') || '').trim();
    const email = String(data.get('email') || '').trim();
    const password = String(data.get('password') || '');
    const code = String(data.get('code') || '').trim();
    const next = {};
    if (pendingEmail) {
      if (!/^\d{6,10}$/.test(code)) next.code = 'Informe o código numérico de 6 a 10 dígitos.';
    } else {
      if (username.length < 1 || username.length > 14) next.username = 'O nome de usuário precisa ter de 1 a 14 caracteres.';
      else if (!/^[a-z0-9][a-z0-9_.-]*$/i.test(username)) next.username = 'Comece com letra ou número. Use apenas letras sem acento, números, ponto, hífen ou sublinhado.';
      if (!email || form.elements.email.validity.typeMismatch || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) next.email = 'Informe um e-mail válido.';
      if (password.length < 8) next.password = 'A senha precisa ter pelo menos 8 caracteres.';
    }
    setError('');
    report(form, next);
    if (Object.keys(next).length) return;
    sending.current = true;
    setBusy(true);
    try {
      if (pendingEmail) {
        await api('/api/auth/verify', { method: 'POST', body: JSON.stringify({ email: pendingEmail, code }) });
        form.reset();
        location.replace('/login?confirmed=1');
      } else {
        await api('/api/auth/register', { method: 'POST', body: JSON.stringify({ email, username, password }) });
        form.reset();
        setPendingEmail(email);
      }
    } catch (err) {
      if (!pendingEmail && err.status === 409) {
        report(form, { username: 'Esse nome de usuário já está em uso. Escolha outro.' });
      } else if (pendingEmail && err.status === 400) {
        report(form, { code: err.message });
      } else if (!err.status || err.status >= 500) {
        setError('Não foi possível conectar. Confira a conexão e tente novamente.');
      } else {
        setError(err.message);
      }
    } finally {
      sending.current = false;
      setBusy(false);
    }
  }

  const title = pendingEmail ? 'Confirme seu e-mail' : 'Criar conta';
  const pendingLabel = pendingEmail ? 'Confirmando…' : 'Criando conta…';
  if (enabled === null) return <AuthLoading title={title} message="Verificando se o cadastro está disponível…"/>;
  const description = optionsFailed ? 'Não conseguimos conferir se o cadastro está disponível.' : !enabled
    ? 'O cadastro ainda não está disponível.'
    : pendingEmail ? 'Se o cadastro foi iniciado, você receberá o código por e-mail.' : 'Escolha seu nome de usuário para começar.';

  return (
    <AuthShell title={title} description={description}
      footer={<>Já tem uma conta? <a href="/login">Entrar</a></>}>
      {optionsFailed && <button type="button" className="auth-submit" onClick={() => {
        setOptionsFailed(false); setEnabled(null); setAttempt(value => value + 1);
      }}>Tentar novamente</button>}
      <AuthPending message={busy ? pendingLabel : ''}/>
      {enabled && (
        <form className="auth-form" noValidate onSubmit={submit} onInput={clear} aria-busy={busy}>
          {pendingEmail ? (
            <div className="auth-field">
              <label htmlFor="auth-code">Código de confirmação</label>
              <input id="auth-code" className="auth-code" name="code" inputMode="numeric" autoComplete="one-time-code"
                required disabled={busy} {...warningAttributes('code', warnings.code)} />
              <AuthFieldWarning field="code" message={warnings.code} />
            </div>
          ) : (
            <>
              <div className="auth-field">
                <label htmlFor="auth-username">Nome de usuário</label>
                <input id="auth-username" name="username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                  required disabled={busy} {...warningAttributes('username', warnings.username)} />
                <AuthFieldWarning field="username" message={warnings.username} />
              </div>
              <div className="auth-field">
                <label htmlFor="auth-email">E-mail</label>
                <input id="auth-email" name="email" type="email" autoComplete="email" autoCapitalize="none"
                  maxLength={254} required disabled={busy} {...warningAttributes('email', warnings.email)} />
                <AuthFieldWarning field="email" message={warnings.email} />
              </div>
              <AuthPassword autoComplete="new-password" minLength={8} warning={warnings.password} disabled={busy} />
            </>
          )}
          <AuthActionError message={error}/>
          <AuthSubmit busy={busy} pendingLabel={pendingLabel}>{pendingEmail ? 'Confirmar e-mail' : 'Criar conta'}</AuthSubmit>
        </form>
      )}
    </AuthShell>
  );
}
