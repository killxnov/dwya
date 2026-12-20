import { useEffect, useState } from 'react';
import { ArrowRight } from 'lucide-react';
import CornerNav from './CornerNav';
import './not-found.css';

export default function NotFound() {
  const [signedIn, setSignedIn] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    fetch('/api/me', { cache: 'no-store', signal: controller.signal })
      .then(response => { if (!controller.signal.aborted) setSignedIn(response.ok); })
      .catch(() => {});
    return () => controller.abort();
  }, []);

  return <main className="dwya-not-found" aria-labelledby="not-found-title">
    <CornerNav href="/">Início</CornerNav>
    <section className="not-found-copy">
      <div className="not-found-number" aria-hidden="true">404</div>
      <h1 id="not-found-title"><span className="sr-only">404: </span>Essa página não foi encontrada.</h1>
      <p>O endereço pode ter mudado ou não existir mais.</p>
      <a className="not-found-action" href={signedIn ? '/perfil' : '/'}>
        {signedIn ? 'Voltar ao meu espaço' : 'Ir para o início'}<ArrowRight size={18} aria-hidden="true" />
      </a>
    </section>
  </main>;
}
