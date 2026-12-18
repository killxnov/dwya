import { useState } from 'react';
import { ArrowLeft, LogOut } from 'lucide-react';
import { adminMutation } from './api';

export default function Logout() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function confirmLogout(event) {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError('');
    try {
      await adminMutation('/api/logout', { method: 'POST' });
      location.replace('/login');
    } catch (err) {
      if (err.status === 401) { location.replace('/login'); return; }
      setError(err.message || 'Não foi possível sair. Tente novamente.');
      setBusy(false);
    }
  }

  return (
    <div className="admin-login" data-theme="dark">
      <div className="login-landscape" />
      <a href="/perfil" className="back-link"><ArrowLeft size={16} />Voltar às configurações</a>
      <main className="login-card glass">
        <h1>Sair da conta?</h1>
        <p>Isso encerra sua sessão neste navegador.</p>
        <form onSubmit={confirmLogout} aria-busy={busy}>
          {error && <p className="form-error" role="alert">{error}</p>}
          <button type="submit" className="primary-button" disabled={busy}>
            <LogOut size={16} />{busy ? 'Saindo…' : 'Confirmar saída'}
          </button>
        </form>
      </main>
    </div>
  );
}
