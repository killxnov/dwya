import {cliArgs,restorePreview,cliSuccess,cliFailure} from './backup-core.mjs';
try {
 const a=cliArgs(process.argv.slice(2),['archive','destination','key-file','approve-offline-export'],['approve-offline-export']);
 cliSuccess(await restorePreview({archive:a.archive,destination:a.destination,keyFile:a['key-file'],allowOffline:a['approve-offline-export']===true}));
}catch {cliFailure();}
