import {readFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const production=process.argv.includes('--production')||process.env.VERCEL_ENV==='production'||
  (process.env.VERCEL==='1'&&!['preview','development'].includes(process.env.VERCEL_ENV));
if(production){
 try{
   const approval=JSON.parse(await readFile(path.join(root,'docs','legal-release.json'),'utf8'));
   const source=await readFile(path.join(root,'src','Legal.jsx'),'utf8');
   const sha256=createHash('sha256').update(source).digest('hex');
   const strings=['controller','contact','effectiveDate','reviewedAt','policyVersion'];
   const flags=['approved','retentionReviewed','processorsReviewed','rightsChannelTested','incidentRunbookApproved','backupRestoreTested'];
   const realDate=value=>/^\d{4}-\d{2}-\d{2}$/.test(value)&&!isNaN(Date.parse(value+'T00:00:00Z'))&&new Date(value+'T00:00:00Z').toISOString().slice(0,10)===value;
   if(!approval||flags.some(key=>approval[key]!==true)||strings.some(key=>typeof approval[key]!=='string'||!approval[key].trim()||/pending|pendente|placeholder|preencher|confirmar|rascunho/i.test(approval[key]))||
      !realDate(approval.effectiveDate)||!realDate(approval.reviewedAt)||
      !(/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(approval.contact)||/^https:\/\/[^\s]+$/i.test(approval.contact))||
      sha256!==approval.sourceSha256||
      /Rascunho para revisão local|Pendente de confirmação|versão de rascunho/i.test(source))throw Error('Missing approved final legal evidence.');
   console.log('DWYA: legal release evidence validated (not legal certification).');
 }catch{
   console.error('DWYA: produção bloqueada. Aprovação do controlador, documentação final, canal de direitos, retenção, operadores e recuperação precisam ser confirmados. Consulte docs/PRIVACIDADE_E_INCIDENTES.md.');
   process.exitCode=1;
 }
}
