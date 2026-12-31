import './private-security.css';
export default function PrivateSessionNotice({session}){
 if(!session.blocked)return null;
 return <div className="private-session-notice" role={session.error?'alert':'status'} aria-live="polite">
  <p>{session.error||'Verificando sessão.'}</p>
  {session.error&&<button type="button" className="secondary-button" onClick={session.retry}>Tentar novamente</button>}
 </div>;
}
