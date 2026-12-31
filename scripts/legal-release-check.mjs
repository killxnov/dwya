import {loadLegalRelease} from './legal-release-core.mjs';
try{
 const release=await loadLegalRelease({explicitProduction:process.argv.includes('--production')});
 if(release)console.log('DWYA: legal release evidence validated (not legal certification).');
}catch{
 console.error('DWYA: produção bloqueada. Aprovação do controlador, documentação final, canal de direitos, retenção, operadores, recuperação e operação de moderação precisam ser confirmados. Consulte docs/PRIVACIDADE_E_INCIDENTES.md.');
 process.exitCode=1;
}
