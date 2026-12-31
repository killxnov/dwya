import {useRef,useState} from 'react';
import {apiErrorMessage,requireOk} from './api';
import {announceSessionChange} from './usePrivateSession';
import PrivateSessionNotice from './PrivateSessionNotice';

// Rendered only by the authenticated settings page after the server returns
// deletionPending=true. No query parameter, public recovery page or direct
// address can render this action without the restricted session.
export default function DeletionPendingSettings({session,theme}){
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const lock=useRef(false);
 const leave=()=>{announceSessionChange();location.replace('/login');};
 async function finish(e){
  e.preventDefault();if(lock.current||session.blocked||!session.deletionPending)return;
  const form=e.currentTarget,password=new FormData(form).get('password');
  if(typeof password!=='string'||!password)return;
  lock.current=true;setBusy(true);setError('');
  try{
   requireOk(await session.mutate('/api/profile-settings/account',{method:'DELETE',body:JSON.stringify({password})}));
   form.reset();leave();
  }catch(err){
   form.reset();
   if(err.code==='DELETION_PENDING'){leave();return;}
   setError(apiErrorMessage(err));
  }finally{lock.current=false;setBusy(false);}
 }
 async function logout(){
  if(lock.current||session.blocked)return;
  lock.current=true;setBusy(true);setError('');
  try{requireOk(await session.mutate('/api/logout',{method:'POST'}));leave();}
  catch(e){setError(apiErrorMessage(e));}
  finally{lock.current=false;setBusy(false);}
 }
 return <><PrivateSessionNotice session={session}/>
  <main data-private-content inert={session.blocked} className="loading-screen editor-loading deletion-pending-settings" data-editor-theme={theme}>
   <section className="editor-card account-delete-card" aria-labelledby="pending-deletion-title">
    <p>Meu perfil · Conta</p>
    <h1 id="pending-deletion-title">Exclusão pendente</h1>
    <p>Sua solicitação anterior não foi concluída. O perfil permanece indisponível e nenhuma edição será reativada. Confirme sua senha para retomar a exclusão definitiva.</p>
    <form onSubmit={finish} className="delete-confirm-form" aria-busy={busy}>
     <label className="field"><span>Confirme sua senha</span><input name="password" type="password" autoComplete="current-password" required maxLength={256} disabled={busy||session.blocked}/></label>
     {error&&<p className="form-error" role="alert">{error}</p>}
     <div className="delete-confirm-actions">
      <button type="button" className="secondary-button" disabled={busy||session.blocked} onClick={logout}>Sair</button>
      <button type="submit" className="primary-button editor-action destructive" disabled={busy||session.blocked}>{busy?'Processando…':'Concluir exclusão definitiva'}</button>
     </div>
    </form>
   </section>
  </main>
 </>;
}
