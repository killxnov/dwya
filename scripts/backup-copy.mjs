import {cliArgs,copyBackup,cliSuccess,cliFailure} from './backup-core.mjs';
try {
 const a=cliArgs(process.argv.slice(2),['archive','destination','key-file','approve-destination'],['approve-destination']);
 cliSuccess(await copyBackup({archive:a.archive,destination:a.destination,keyFile:a['key-file'],approved:a['approve-destination']===true}));
}catch {cliFailure();}
