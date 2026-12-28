import {cliArgs,createBackup,cliSuccess,cliFailure} from './backup-core.mjs';
try {
 const a=cliArgs(process.argv.slice(2),['source','destination','key-file','approve-offline-export'],['approve-offline-export']);
 cliSuccess(await createBackup({source:a.source,destination:a.destination,keyFile:a['key-file'],allowOffline:a['approve-offline-export']===true}));
}catch {cliFailure();}
