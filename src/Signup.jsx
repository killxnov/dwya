import { useEffect, useRef, useState } from 'react';
import { AuthActionError, AuthLoading, AuthPending, AuthFieldWarning, AuthPassword, AuthShell, AuthSubmit, useAuthWarnings, warningAttributes } from './AuthShell';
import { api, apiErrorMessage, requireOk } from './api';
import useCooldown from './useCooldown.js';
import { usernameError } from './username-rules';
import { signupTermsVersion } from './signup-terms-options.js';

export default function Signup() {
  const [enabled, setEnabled] = useState(null);
  const [termsVersion,setTermsVersion]=useState(null);
  const [termsAccepted,setTermsAccepted]=useState(false);
  const [termsNotice,setTermsNotice]=useState('');
  const termsFocusPending=useRef(false);
  const [optionsFailed, setOptionsFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const sending = useRef(false);
  const cooldown=useCooldown(), resendCooldown=useCooldown();
  const [notice,setNotice]=useState('');
  const [pendingEmail, setPendingEmail] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const { warnings, report, clear } = useAuthWarnings();
  useEffect(() => {
    let active = true;
    api('/api/auth/options').then(data => { if (active) { const legal=typeof __DWYA_LEGAL_PUBLIC__!=='undefined'?__DWYA_LEGAL_PUBLIC__:null;const version=signupTermsVersion(data,legal);setTermsVersion(version);setTermsAccepted(false);setEnabled(version!==null); } })
      .catch(() => { if (active) { setOptionsFailed(true);setTermsVersion(null);setTermsAccepted(false);setEnabled(false); } });
    return () => { active = false; };
  }, [attempt]);

  useEffect(()=>{if(!enabled||pendingEmail||!termsFocusPending.current)return;termsFocusPending.current=false;const frame=requestAnimationFrame(()=>document.getElementById('auth-termsAccepted')?.focus());return()=>cancelAnimationFrame(frame);},[enabled,pendingEmail,termsVersion]);
  function refreshTerms(message=''){
    setTermsAccepted(false);setTermsVersion(null);setTermsNotice(message);termsFocusPending.current=Boolean(message);setOptionsFailed(false);setEnabled(null);setAttempt(value=>value+1);
  }
  function changeTerms(event){setTermsAccepted(event.target.checked);if(event.target.checked)setTermsNotice('');clear(event);}

  async function submit(event) {
    event.preventDefault();
    if (sending.current || cooldown.active() || (!pendingEmail && (!enabled || !termsVersion))) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const username = String(data.get('username') || '').trim();
    const email = String(data.get('email') || '').trim();
    const password = String(data.get('password') || '');
    const passwordConfirmation = String(data.get('passwordConfirmation') || '');
    const code = String(data.get('code') || '').trim();
    const next = {};
    if (pendingEmail) {
      if (!/^\d{6,10}$/.test(code)) next.code = 'Informe o código numérico de 6 a 10 dígitos.';
    } else {
      const usernameIssue = usernameError(username);
      if (usernameIssue) next.username = usernameIssue;
      if (!email || form.elements.email.validity.typeMismatch || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) next.email = 'Informe um e-mail válido.';
      if ([...password].length < 8) next.password = 'Mínimo de 8 caracteres.';
      else if (new TextEncoder().encode(password).length > 72) next.password = 'Senha muito longa. Use uma senha mais curta.';
      if (!passwordConfirmation) next.passwordConfirmation = 'Confirme sua senha.';
      else if (passwordConfirmation !== password) next.passwordConfirmation = 'As senhas não coincidem.';
      if(!termsAccepted||data.get('termsAccepted')!=='yes')next.termsAccepted='Aceite os Termos de uso para criar sua conta.';
    }
    setError('');
    report(form, next);
    if (Object.keys(next).length) return;
    sending.current = true;
    setBusy(true);
    try {
      if (pendingEmail) {
        requireOk(await api('/api/auth/verify', { method: 'POST', body: JSON.stringify({ email: pendingEmail, code }) }));
        form.reset();
        location.replace('/login');
      } else {
        requireOk(await api('/api/auth/register', { method: 'POST', body: JSON.stringify({ email, username, password, passwordConfirmation, termsAccepted:true,termsVersion }) }));
        form.reset();setTermsAccepted(false);setTermsNotice('');
        setPendingEmail(email);resendCooldown.start(60);
      }
    } catch (err) {
      if (!pendingEmail && err.code === 'TERMS_VERSION_STALE') {
        refreshTerms('Os Termos de uso foram atualizados. Leia a nova versão e confirme novamente.');
      } else if (!pendingEmail && err.code === 'TERMS_REQUIRED') {
        setTermsAccepted(false);setTermsNotice('Aceite os Termos de uso para criar sua conta.');report(form,{termsAccepted:'Aceite os Termos de uso para criar sua conta.'});
      } else if (!pendingEmail && err.code === 'PASSWORD_CONFIRMATION_INVALID') {
        report(form, { passwordConfirmation: 'Confirme a senha exatamente como foi digitada.' });
      } else if (!pendingEmail && err.status === 409) {
        report(form, { username: 'Esse nome de usuário já está em uso. Escolha outro.' });
      } else if (pendingEmail && err.status === 400) {
        report(form, { code: err.message });
      } else if (err.status===429) {
        cooldown.start(err.retryAfter||60);setError(apiErrorMessage(err));
      } else {
        setError(apiErrorMessage(err));
      }
    } finally {
      if(form.elements.password)form.elements.password.value='';
      if(form.elements.passwordConfirmation)form.elements.passwordConfirmation.value='';
      if(form.elements.code)form.elements.code.value='';
      sending.current = false;
      setBusy(false);
    }
  }

  async function resend(){
    if(sending.current||!pendingEmail||resendCooldown.active())return;
    sending.current=true;setBusy(true);setError('');setNotice('');
    try{requireOk(await api('/api/auth/resend',{method:'POST',body:JSON.stringify({email:pendingEmail})}));resendCooldown.start(60);setNotice('Se a confirmação ainda estiver pendente, um novo código será enviado.');}
    catch(e){if(e.status===429)resendCooldown.start(e.retryAfter||60);setError(apiErrorMessage(e));}
    finally{sending.current=false;setBusy(false);}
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
      {!enabled&&!pendingEmail&&termsNotice&&<><AuthActionError message="Os Termos de uso foram atualizados. Recarregue a página para consultar a versão vigente."/><button type="button" className="auth-submit" onClick={()=>location.reload()}>Recarregar página</button></>}
      {(pendingEmail || enabled) && (
        <form className="auth-form" noValidate onSubmit={submit} onInput={clear} aria-busy={busy}>
          {pendingEmail ? (
            <div className="auth-field">
              <label htmlFor="auth-code">Código de confirmação</label>
              <input id="auth-code" className="auth-code" name="code" inputMode="numeric" autoComplete="one-time-code"
                required maxLength={10} pattern="[0-9]{6,10}" disabled={busy} {...warningAttributes('code', warnings.code)} />
              <AuthFieldWarning field="code" message={warnings.code} />
            </div>
          ) : (
            <>
              <div className="auth-field">
                <label htmlFor="auth-username">Nome de usuário</label>
                <input id="auth-username" name="username" autoComplete="username" autoCapitalize="none" spellCheck={false}
                  required maxLength={14} disabled={busy} {...warningAttributes('username', warnings.username)} />
                <AuthFieldWarning field="username" message={warnings.username} />
              </div>
              <div className="auth-field">
                <label htmlFor="auth-email">E-mail</label>
                <input id="auth-email" name="email" type="email" autoComplete="email" autoCapitalize="none"
                  maxLength={254} required disabled={busy} {...warningAttributes('email', warnings.email)} />
                <AuthFieldWarning field="email" message={warnings.email} />
              </div>
              <AuthPassword autoComplete="new-password" minLength={8} warning={warnings.password} disabled={busy} />
              <AuthPassword autoComplete="new-password" minLength={8} name="passwordConfirmation" label="Confirme a senha" visibilityLabel="confirmação de senha" warning={warnings.passwordConfirmation} disabled={busy} />
            </>
          )}
          {!pendingEmail&&<div className="auth-field auth-terms-field">
            <div className="auth-terms-row"><input id="auth-termsAccepted" type="checkbox" name="termsAccepted" value="yes" checked={termsAccepted} onChange={changeTerms} required disabled={busy} {...warningAttributes('termsAccepted',termsNotice||warnings.termsAccepted)}/><div className="auth-terms-copy"><label htmlFor="auth-termsAccepted">Li e concordo com os Termos de uso.</label> <a href="/termos" target="_blank" rel="noopener noreferrer">Ler os Termos<span className="sr-only"> (abre em nova aba)</span></a></div></div>
            <AuthFieldWarning field="termsAccepted" message={termsNotice||warnings.termsAccepted}/>
          </div>}
          <AuthActionError message={error}/>
          <AuthSubmit busy={busy} disabled={cooldown.seconds>0||(!pendingEmail&&!termsAccepted)} pendingLabel={pendingLabel}>{pendingEmail ? 'Confirmar e-mail' : 'Criar conta'}</AuthSubmit>
          {cooldown.seconds>0&&<p className="auth-feedback">Aguarde {cooldown.seconds}s.</p>}
          {pendingEmail&&<div className="auth-extra-actions"><button type="button" className="text-button" onClick={resend} disabled={busy||resendCooldown.seconds>0}>{resendCooldown.seconds>0?`Reenviar em ${resendCooldown.seconds}s`:'Reenviar código'}</button><button type="button" className="text-button" disabled={busy} onClick={()=>{setPendingEmail('');setError('');setNotice('');refreshTerms();}}>Usar outro e-mail</button></div>}
          {notice&&<p className="auth-feedback" role="status">{notice}</p>}
        </form>
      )}
    </AuthShell>
  );
}
