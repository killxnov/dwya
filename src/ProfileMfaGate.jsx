import AdminMfa from './AdminMfa';
import PrivateSessionNotice from './PrivateSessionNotice';
import './profile-editor.css';
import './editor-light.css';
import './admin-mfa.css';

export default function ProfileMfaGate({session,onVerified,theme='dark',dirty=false,error='',children,dialog=null}){
 return <><PrivateSessionNotice session={session}/><div data-private-content inert={session.blocked} className="admin-layout profile-editor" data-theme={theme} data-editor-theme={theme}>
  <main className="admin-main profile-mfa-workspace" inert={!!dialog}>
    <AdminMfa session={session} purpose="profile" onVerified={onVerified} onInvalid={session.retry}/>
    {dirty&&<p className="mfa-profile-note" role="status">Suas alterações não salvas permanecem nesta tela. Depois da confirmação, revise e salve novamente.</p>}
    {error&&<p className="mfa-profile-note" role="alert">{error}</p>}
    <div className="mfa-profile-actions">{children}</div>
  </main>
  {dialog}
 </div></>;
}
