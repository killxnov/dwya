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

export function createMaskedInputParser(){
 let value='',escape='',pasting=false,finished=false;
 const terminate=(kind,extra={})=>{
  finished=true;const out=value;value='';escape='';
  return kind==='done'?{kind,value:out,...extra}:{kind};
 };
 return {
  get escapePending(){return Boolean(escape);},
  feed(chunk){
   if(finished)return {kind:'invalid'};
   const chars=Array.from(chunk);
   for(let i=0;i<chars.length;i++){
    const c=chars[i];
    if(c==='\u0003'||c==='\u0004')return terminate('cancelled');
    if(escape||c==='\u001b'){
     escape+=c;
     const marker=pasting?'\u001b[201~':'\u001b[200~';
     if(!marker.startsWith(escape))return terminate('invalid');
     if(escape===marker){escape='';pasting=!pasting;}
     continue;
    }
    if(c==='\r'||c==='\n'){
     if(pasting)return terminate('invalid');
     const rest=chars.slice(i+1).join('');
     if(rest!==''&&!(c==='\r'&&rest==='\n'))return terminate('invalid');
     return terminate('done',{skipFollowingLF:c==='\r'&&rest===''});
    }
    if(c==='\b'||c==='\u007f'){
     if(pasting)return terminate('invalid');
     value=Array.from(value).slice(0,-1).join('');continue;
    }
    if(c.codePointAt(0)<32||c.codePointAt(0)===127||value.length+c.length>1024)return terminate('invalid');
    value+=c;
   }
   return {kind:'pending'};
  },
  discard(){value='';escape='';finished=true;}
 };
}

export async function askSetupValue(io,kind){
 const owner=kind==='owner';
 if(!owner&&kind!=='key')throw Error('INPUT_REJECTED');
 for(let attempt=0;attempt<3;attempt++){
  let answer;
  try{
   answer=await io.ask(owner?
    'UUID do titular confirmado em SITE_ADMIN_IDS (36 caracteres, sem aspas ou colchetes): ':
    'Chave sb_publishable_ do projeto DWYA (nunca service/secret): ');
  }catch(err){
   if(err?.message!=='INPUT_INVALID')throw err;
   io.info('Entrada não reconhecida pelo terminal. Digite ou use a opção Colar do terminal; não use atalhos que enviem caracteres de controle.');
   continue;
  }
  const candidate=owner?answer.trim():answer;
  if((owner?UUID:KEY).test(candidate))return candidate;
  io.info(owner?'UUID inválido. Informe apenas um UUID com os quatro hífens, sem JSON, aspas ou parênteses.':
    'Formato de chave inválido. Use exclusivamente a chave publishable do projeto DWYA, sem espaços ou aspas.');
 }
 throw Error(owner?'INVALID_OWNER':'PUBLISHABLE_KEY_REQUIRED');
}

function terminalIO(){
 const {stdin,stderr,stdout}=process;
 if(!stdin.isTTY||!stdout.isTTY||!stderr.isTTY||typeof stdin.setRawMode!=='function')throw Error('PRIVATE_TTY_REQUIRED');
 let alternate=false,skipLeadingLF=false;
 const info=(msg)=>stderr.write(msg+'\n');
 const clearSecret=()=>{if(alternate){stderr.write('\x1b[2J\x1b[H\x1b[?1049l');alternate=false;}};
 const secret=(value)=>{stderr.write('\x1b[?1049h\x1b[2J\x1b[H');alternate=true;info('Chave TOTP (não copie em chat, logs, arquivos ou histórico):');info(value);};
 const ask=(label)=>new Promise((resolve,reject)=>{
  const parser=createMaskedInputParser();
  let timer,settled=false;
  stderr.write(label);stdin.setRawMode(true);stdin.setEncoding('utf8');
  const finish=(result)=>{
   if(settled)return;
   settled=true;clearTimeout(timer);parser.discard();stdin.off('data',read);stdin.pause();stdin.setRawMode(false);stderr.write('\n');
   skipLeadingLF=result.skipFollowingLF===true;
   if(result.kind==='done')resolve(result.value);
   else reject(Error(result.kind==='cancelled'?'INPUT_CANCELLED':'INPUT_INVALID'));
  };
  function read(chunk){
   if(skipLeadingLF&&chunk.length){skipLeadingLF=false;if(chunk.startsWith('\n'))chunk=chunk.slice(1);}
   clearTimeout(timer);
   const result=parser.feed(chunk);
   if(result.kind!=='pending'){finish(result);return;}
   if(parser.escapePending)timer=setTimeout(()=>finish({kind:'invalid'}),200);
  }
  stdin.on('data',read);stdin.resume();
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
  io.info('A entrada é invisível por segurança. Digite ou cole pelo menu do terminal (não use Ctrl+V se ele enviar caracteres de controle), depois pressione Enter.');
  const owner=await askSetupValue(io,'owner');
  const key=await askSetupValue(io,'key');
  const json=await enrollAdmin({client:newClient(key),owner,io});
  io.info('Resultado: copie apenas o JSON abaixo para SITE_ADMIN_TOTP_FACTORS (Sensitive, Production) na Vercel. Não envie em chat.');
  process.stdout.write(json+'\n');
 }catch(err){
  if(err?.message==='INVALID_OWNER')process.stderr.write('Limite de tentativas: UUID no formato incorreto. Nenhuma conexão foi iniciada.\n');
  if(err?.message==='PUBLISHABLE_KEY_REQUIRED')process.stderr.write('Limite de tentativas: chave publishable no formato incorreto. Nenhuma conexão foi iniciada.\n');
  if(err?.message==='INPUT_INVALID')process.stderr.write('Entrada do terminal não reconhecida. Use digitação direta em terminal privado.\n');
  process.stderr.write('Operação não concluída. Se houve cadastro parcial, preserve os autenticadores existentes e solicite revisão antes de repetir; nenhum ID será emitido.\n');process.exitCode=1;}
 finally{io?.clearSecret();}
}
