import React from 'react';
import { safeLinkUrl } from './profile-safety.js';
import './legal.css';

// Content remains unapproved until the controller reviews the final pre-age copy.
const LEGAL_CONTENT_REVIEWED = false;
const legalPublic = LEGAL_CONTENT_REVIEWED && typeof __DWYA_LEGAL_PUBLIC__ !== 'undefined' ? __DWYA_LEGAL_PUBLIC__ : null;

const privacy = [
  ['Quais dados são tratados?', 'Na conta, identificação escolhida, e-mail e credenciais de autenticação protegidas; no perfil, nome, descrição, links, imagens e preferências que você decidir informar. O e-mail de cadastro não é apresentado como dado do perfil público. Registros técnicos mínimos podem ser tratados para segurança e funcionamento.'],
  ['Perfil público e rascunhos', 'O conteúdo que você publicar no DWYA pode ser visto, compartilhado e indexado por mecanismos de busca. Não inclua documentos, dados sensíveis ou informações de outras pessoas sem autorização. O rascunho deve ser reservado ao titular; a política de mídia e seus testes integram a revisão técnica antes da publicação definitiva.'],
  ['Finalidade e bases legais', 'As finalidades previstas são prestar o serviço, manter a conta/autenticação, apoiar a segurança e atender obrigações aplicáveis. A identificação das bases legais por finalidade, categorias de titulares e prazos será concluída e aprovada pelo controlador antes da publicação definitiva.'],
  ['Fornecedores e transferências', 'A infraestrutura utiliza Vercel para hospedagem, Supabase para autenticação, banco e armazenamento, e Resend para e-mails. A verificação de papéis, contratos, transferências internacionais e mecanismos de proteção permanece pendente de aprovação do controlador.'],
  ['Retenção e exclusão', 'A exclusão da conta solicita a retirada do perfil, rascunho e mídia sob controle do serviço. Cópias externas podem permanecer por prazo limitado conforme política de retenção e obrigações legais; resultados de busca, compartilhamentos e cópias feitas por terceiros não estão sob controle direto do DWYA. O calendário definitivo e a verificação de recuperação ainda devem ser aprovados.'],
  ['Seus direitos', 'A legislação pode assegurar confirmação do tratamento, acesso, correção, informação, oposição, revogação de consentimento quando aplicável, portabilidade ou eliminação nos termos legais. O processo inclui verificação proporcional da identidade; não envie senhas ou documentos desnecessários.'],
  ['Controlador e contato', 'Pendente de confirmação: identidade oficial do controlador, canal de privacidade, procedimento e responsáveis pela resposta às solicitações e incidentes. Não há canal ativo indicado nesta versão de rascunho.'],
];
const terms = [
  ['Acesso e proteção de crianças e adolescentes', 'As páginas públicas do DWYA podem ser consultadas por pessoas de qualquer idade, sem necessidade de conta. A criação de conta por crianças e adolescentes somente será disponibilizada quando as proteções exigidas estiverem implementadas e validadas, incluindo a participação e o vínculo com responsável legal quando aplicáveis e instrumentos adequados de supervisão. O aceite destes Termos não comprova idade, identidade, autorização ou vínculo familiar e não substitui a participação do responsável exigida pela legislação. Crianças, adolescentes e seus responsáveis devem poder exercer os direitos aplicáveis, solicitar orientação, correção e contestação. Não publique informações que exponham menores indevidamente, nem conteúdo sexual, violento, abusivo, discriminatório, de exploração ou inadequado à sua proteção. Use o canal de denúncia, quando disponível, para indicar a ocorrência ou referência técnica; não envie documentos de menores, imagens íntimas ou cópias de material ilegal. Em caso de risco imediato, procure os serviços públicos competentes.'],
  ['O serviço', 'O DWYA permite criar e administrar uma página pessoal de apresentação e links. Esta versão não oferece pagamentos, assinaturas ou cobrança.'],
  ['Conta e responsabilidade', 'Proteja suas credenciais e não compartilhe sessões. Informe apenas dados que você tenha direito de usar. Não utilize o serviço para fraude, spam, assédio, conteúdo ilícito ou ataques à infraestrutura.'],
  ['Conteúdo e links', 'Você decide o conteúdo publicado. Links externos seguem as regras dos respectivos serviços. Conteúdo público pode ser copiado ou compartilhado fora do DWYA. Não publique dados sensíveis nem materiais de terceiros sem autorização.'],
  ['Disponibilidade e encerramento', 'O serviço conta com recursos limitados e pode sofrer manutenção, indisponibilidade ou suspensão por abuso. Você pode solicitar exclusão da conta. O procedimento de moderação, contestação e conservação legal de dados ainda está em revisão.'],
  ['Versão e contato', 'Pendente de confirmação: responsável pelo serviço, vigência oficial, condições definitivas, canal de suporte e política de moderação. Esta versão é apenas um rascunho local e não deve constituir os termos definitivos de produção.'],
];
export default function Legal({kind='privacy'}) {
  const isTerms=kind==='terms';
  const title=isTerms?'Termos de uso':'Privacidade';
  const contactHref=legalPublic ? safeLinkUrl(/^https:\/\//i.test(legalPublic.contact) ? legalPublic.contact : 'mailto:'+legalPublic.contact) : '';
  return <main className="dwya-legal" aria-labelledby="legal-title">
    <a className="dwya-legal-home" href="/">dwya<span>.</span></a>
    <nav className="dwya-legal-nav" aria-label="Documentos"><a href="/privacidade" aria-current={!isTerms?'page':undefined}>Privacidade</a><a href="/termos" aria-current={isTerms?'page':undefined}>Termos de uso</a></nav>
    <h1 id="legal-title">{title}</h1>
    {!legalPublic && <aside className="dwya-legal-draft" aria-label="Status do documento"><strong>Rascunho para revisão local</strong><p>A publicação e a abertura de novos cadastros com estes documentos dependem da aprovação do controlador. Não são documentos definitivos nem certificação de conformidade com a LGPD.</p></aside>}
    {(isTerms?terms:privacy).map(([heading,body])=><section key={heading}><h2>{heading}</h2><p>{body}</p></section>)}
    {legalPublic && <section aria-label="Identificação e vigência"><h2>Identificação e vigência</h2><p>Responsável pelo serviço e controlador: {legalPublic.controller}.</p><p>Canal de atendimento: {contactHref?<a href={contactHref}>{legalPublic.contact}</a>:legalPublic.contact}.</p><p>Vigência: {legalPublic.effectiveDate}. Versão: {legalPublic.policyVersion}.</p></section>}
    <div className="dwya-legal-bottom"><a href="/login">Entrar</a><a href="/signup">Cadastro</a></div>
  </main>;
}
