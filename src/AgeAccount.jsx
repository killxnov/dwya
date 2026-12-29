import { useRef,useState } from 'react';
import AgeBand from './AgeBand';
import { apiErrorMessage } from './api';

export function readAgeStatus(data){
  if(!['unknown','age16','age17','adult'].includes(data?.ageBand)||typeof data.publicationAllowed!=='boolean'||typeof data.declarationEnabled!=='boolean')throw new Error('Não foi possível confirmar a política de conta.');
  return {ageBand:data.ageBand,publicationAllowed:data.publicationAllowed===true&&data.ageBand==='adult'&&data.reviewNeeded===false&&data.safetyReviewRequired===false,declarationEnabled:data.declarationEnabled,reviewNeeded:data.reviewNeeded!==false,safetyReviewRequired:data.safetyReviewRequired!==false};
}
export default function AgeAccount({status,error,onRetry,onDeclare,disabled}){
  const [band,setBand]=useState(''),[busy,setBusy]=useState(false),[message,setMessage]=useState('');
  const lock=useRef(false);
  async function submit(e){
    e.preventDefault();
    if(lock.current||disabled||!status?.declarationEnabled||status.safetyReviewRequired||status.ageBand!=='unknown'||!['under16','age16','age17','adult'].includes(band))return;
    lock.current=true;setBusy(true);setMessage('');
    try{await onDeclare(band);setBand('');}
    catch(err){setMessage(apiErrorMessage(err));}
    finally{lock.current=false;setBusy(false);}
  }
  return <section className="editor-card age-account" aria-labelledby="age-account-heading">
    <h2 id="age-account-heading">Faixa etária e privacidade</h2>
    {!status?<><p>{error||'Consultando as regras de publicação da conta.'} Enquanto não houver confirmação, salve somente como rascunho.</p>{error&&<button className="secondary-button editor-action" type="button" disabled={disabled} onClick={onRetry}>Tentar novamente</button>}</>:
    status.safetyReviewRequired?<><p role="status">Esta conta precisa de revisão de segurança. A publicação e uma nova declaração estão indisponíveis enquanto a situação é analisada. Você pode editar seu rascunho, acessar seus dados e solicitar a exclusão da conta.</p><p>Para ajuda ou correção de uma informação, consulte o atendimento em Privacidade.</p></>:status.ageBand==='unknown'?<>
      <p>A faixa etária desta conta ainda não foi informada. Você pode editar seu rascunho e exercer seus direitos de conta, mas novas publicações estão indisponíveis.</p>
      {status.declarationEnabled?<form className="age-account-form" onSubmit={submit}>
        <AgeBand value={band} onChange={setBand} disabled={disabled||busy}/>
        <p className="age-policy-copy">Sua informação é declarada, não uma confirmação independente da idade. <a href="/privacidade">Conheça a política.</a></p>
        {band==='under16'&&<p role="status">Esta faixa etária ainda não está disponível para novos cadastros. Se confirmar, sua conta existente será sinalizada para revisão de segurança. Isso não exclui seus dados nem altera automaticamente o perfil já publicado.</p>}<button type="submit" className="primary-button editor-action" disabled={!band||disabled||busy}>{busy?'Enviando.':band==='under16'?'Solicitar revisão de segurança':'Informar faixa etária'}</button>
        {message&&<p role="alert">{message}</p>}
      </form>:<p>O preenchimento será disponibilizado após a validação das proteções necessárias.</p>}
    </>:<>
      <p>Faixa etária informada: {status.ageBand==='adult'?'18 anos ou mais':status.ageBand==='age16'?'16 anos':'17 anos'}. Esta informação não é exibida em seu perfil público.</p>
      {!status.publicationAllowed&&<p>Novas publicações permanecem indisponíveis. {status.reviewNeeded?'A declaração da faixa etária ainda precisa de revisão. ':''}Você pode salvar seu rascunho e acessar seus dados. Se precisar corrigir sua informação, consulte o atendimento em Privacidade.</p>}
    </>}
    <a href="/privacidade">Política de Privacidade e atendimento</a>
  </section>;
}
