import {readFile,lstat,realpath} from 'node:fs/promises';
import path from 'node:path';
import {REPO,cliArgs,cliSuccess,cliFailure,createBackup,copyBackup} from './backup-core.mjs';
try {
 const a=cliArgs(process.argv.slice(2),['config']);
 if(!a.config||!path.isAbsolute(a.config))throw Error();
 const st=await lstat(a.config);if(!st.isFile()||st.isSymbolicLink()||st.size>16384)throw Error();
 const actual=await realpath(a.config),relative=path.relative(REPO,actual);
 // The checked-in example cannot activate any run.
 if(relative===''||(!relative.startsWith('..'+path.sep)&&relative!=='..'&&!path.isAbsolute(relative)))throw Error();
 const c=JSON.parse(await readFile(actual,'utf8'));
 if(c.enabled!==true||c.ownerApproved!==true||!c.approvedExternalDestination)throw Error();
 if(typeof c.source!=='string'||!path.isAbsolute(c.source)||!Number.isInteger(c.maxSourceAgeHours)||c.maxSourceAgeHours<1||c.maxSourceAgeHours>168)throw Error();
 const source=await realpath(c.source);
 const sourceRelative=path.relative(REPO,source);
 if(sourceRelative===''||(!sourceRelative.startsWith('..'+path.sep)&&sourceRelative!=='..'&&!path.isAbsolute(sourceRelative)))throw Error();
 const marker=path.join(source,'.dwya-export.json'),markerStat=await lstat(marker);
 if(!markerStat.isFile()||markerStat.isSymbolicLink()||markerStat.size>4096)throw Error();
 const sourceInfo=JSON.parse(await readFile(marker,'utf8'));
 const age=Date.now()-Date.parse(sourceInfo.snapshotAt);
 if(sourceInfo.liveProduction!==false||!Number.isFinite(age)||age<-300000||age>c.maxSourceAgeHours*3600000)throw Error('Missing or stale offline export. Cannot meet recovery target.');
 const fresh=await createBackup({source:c.source,destination:c.localDestination,keyFile:c.keyFile,allowOffline:c.allowOfflineExport===true});
 const copied=await copyBackup({archive:fresh.archive,destination:c.approvedExternalDestination,keyFile:c.keyFile,approved:true});
 cliSuccess(copied);
}catch {cliFailure();}
