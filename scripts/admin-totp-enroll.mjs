import {createClient} from '@supabase/supabase-js';
import {pathToFileURL} from 'node:url';

const ORIGIN='https://mznuvsjpvhulomhzzeog.supabase.co';
const UUID=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const TOKEN=/^[0-9]{6}$/;
const KEY=/^sb_publishable_[A-Za-z0-9_-]{20,100}$/;
const checked=(result)=>{if(!result||result.error||!result.data)throw Error('OPERATION_FAILED');return result.data;};
export function guardedFetch(input,init){
 const u=new URL(typeof input==='string'||input instanceof URL?input:input.url);
 if(u.origin!==ORIGIN||u.username||u.password||!u.pathname.startsWith('/auth/v1/'))throw Error('TARGET_REJECTED');
 return fetch(input,{...init,redirect:'error',signal:AbortSignal.timeout(20000)});
}
export function newClient(key){
 if(!KEY.test(key))throw Error('PUBLISHABLE_KEY_REQUIRED');
 return createClient(ORIGIN,key,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false,debug:false},global:{fetch:guardedFetch}});
}

export async function enrollAdmin({client,owner,io}){
 if(!UUID.test(owner))throw Error('INVALID_OWNER');
 const auth=client.auth;
 const expected=owner.toLowerCase();
 const selected=[];
 let active=false;
 const signOut=async()=>{
  if(active){const result=await auth.signOut({scope:'local'});active=false;if(result?.error)throw Error('LOGOUT_UNCONFIRMED');}
 };
 const login=async()=>{
  const email=await io.ask('E-mail da conta DWYA (não é do painel Supabase): ');
  let password=await io.ask('Senha DWYA: ');
  if(!email||!password)throw Error('INPUT_REJECTED');
  try {
   const response=await auth.signInWithPassword({email,password});
   active=Boolean(response?.data?.session);
   checked(response);
   const user=checked(await auth.getUser()).user;
   if(!active||user?.id?.toLowerCase()!==expected)throw Error('WRONG_ACCOUNT');
  }finally{password='';}
 };
 const factors=async()=>{
  const list=checked(await auth.mfa.listFactors()).all;
  if(!Array.isArray(list)||list.length>10||list.some(f=>!UUID.test(f.id)||!['verified','unverified'].includes(f.status)))throw Error('INVALID_FACTORS');
  if(list.some(f=>f.status!=='verified'||f.factor_type!=='totp'))throw Error('EXISTING_FACTOR_REQUIRES_REVIEW');
  return list;
 };
 const verify=async(id)=>{
  let code=await io.ask('Código TOTP novo de 6 dígitos: ');
  try{
   if(!TOKEN.test(code))throw Error('INVALID_CODE');
   checked(await auth.mfa.challengeAndVerify({factorId:id,code}));
   const assurance=checked(await auth.mfa.getAuthenticatorAssuranceLevel());
   if(assurance.currentLevel!=='aal2')throw Error('AAL2_NOT_VERIFIED');
  }finally{code='';}
 };
 try{
  await login();
  const initial=await factors();
  if(initial.length){
   io.info('Fatores TOTP existentes verificados:');
   initial.forEach((f,i)=>io.info(String(i+1)+': '+f.id));
   const pick=async()=>{
    const i=await io.ask('Número do fator existente que você controla: ');
    const f=/^(?:[1-9]|10)$/.test(i)?initial[Number(i)-1]:null;
    if(!f||selected.includes(f.id))throw Error('INVALID_SELECTION');
    selected.push(f.id);
    await verify(f.id);
   };
   await pick();
   if(initial.length>=2)await pick();
  }
  while(selected.length<2){
   const label=selected.length===0?'principal':'reserva';
   if(await io.ask('Confirme novo TOTP '+label+' em autenticador independente digitando CADASTRAR: ')!=='CADASTRAR')throw Error('CANCELLED');
   const data=checked(await auth.mfa.enroll({factorType:'totp',friendlyName:'DWYA '+label}));
   if(!UUID.test(data.id)||selected.includes(data.id)||typeof data.totp?.secret!=='string'||!/^[A-Z2-7]{16,128}$/i.test(data.totp.secret))throw Error('INVALID_ENROLLMENT');
   io.secret(data.totp.secret);
   try{
    if(await io.ask('Adicione manualmente a chave ao autenticador e confirme digitando SALVO: ')!=='SALVO')throw Error('CANCELLED');
   }finally{io.clearSecret();}
   await verify(data.id);
   selected.push(data.id);
  }
  const after=await factors();
  if(!selected.every(id=>after.some(f=>f.id===id)))throw Error('FACTOR_NOT_VERIFIED');
  // Verify independently in freshly authenticated sessions, no reuse of an AAL2 session.
  await signOut();
  for(const id of selected){
   io.info('Validação em novo login do fator '+(selected.indexOf(id)+1)+'. Aguarde código TOTP novo.');
   await login();
   await verify(id);
   await signOut();
  }
  return JSON.stringify({[expected]:selected});
 }finally{await signOut();}
}

function terminalIO(){
 const {stdin,stderr,stdout}=process;
 if(!stdin.isTTY||!stdout.isTTY||!stderr.isTTY||typeof stdin.setRawMode!=='function')throw Error('PRIVATE_TTY_REQUIRED');
 let alternate=false;
 const info=(msg)=>stderr.write(msg+'\n');
 const clearSecret=()=>{if(alternate){stderr.write('\x1b[2J\x1b[H\x1b[?1049l');alternate=false;}};
 const secret=(value)=>{stderr.write('\x1b[?1049h\x1b[2J\x1b[H');alternate=true;info('Chave TOTP (não copie em chat, logs, arquivos ou histórico):');info(value);};
 const ask=(label)=>new Promise((resolve,reject)=>{
  let input='';
  stderr.write(label);stdin.setRawMode(true);stdin.resume();stdin.setEncoding('utf8');
  const finish=(error)=>{stdin.off('data',read);stdin.setRawMode(false);stdin.pause();stderr.write('\n');const out=input;input='';error?reject(Error('INPUT_CANCELLED')):resolve(out);};
  function read(chunk){
   for(const char of chunk){
    if(char==='\u0003'||char==='\u0004'||char==='\u001b'){finish(true);return;}
    if(char==='\r'||char==='\n'){finish(false);return;}
    if(char==='\b'||char==='\u007f'){input=Array.from(input).slice(0,-1).join('');continue;}
    if(char.codePointAt(0)<32||char.codePointAt(0)===127||input.length>=1024){finish(true);return;}
    input+=char;
   }
  }
  stdin.on('data',read);
 });
 return {info,ask,secret,clearSecret};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
 let io;
 try{
  if(process.argv.length!==2||process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||process.env.NODE_DEBUG||process.env.NODE_OPTIONS)throw Error('UNSAFE_EXECUTION');
  io=terminalIO();
  io.info('Somente titular, Windows Terminal privado, sem transcrição, gravação, compartilhamento, redirecionamento ou automação. A confirmação de novo fator pode revogar outras sessões. Não remova fatores existentes.');
  if(await io.ask('Digite AUTORIZO para confirmar: ')!=='AUTORIZO')throw Error('CANCELLED');
  const owner=await io.ask('UUID do titular confirmado em SITE_ADMIN_IDS (não de outra conta): ');
  if(!UUID.test(owner))throw Error('INVALID_OWNER');
  const key=await io.ask('Chave sb_publishable_ do projeto DWYA (nunca service/secret): ');
  const json=await enrollAdmin({client:newClient(key),owner,io});
  io.info('Resultado: copie apenas o JSON abaixo para SITE_ADMIN_TOTP_FACTORS (Sensitive, Production) na Vercel. Não envie em chat.');
  process.stdout.write(json+'\n');
 }catch{process.stderr.write('Operação não concluída. Se houve cadastro parcial, preserve os autenticadores existentes e solicite revisão antes de repetir; nenhum ID será emitido.\n');process.exitCode=1;}
 finally{io?.clearSecret();}
}
