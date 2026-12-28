import { createHash } from 'node:crypto';

const ENDPOINT = 'https://api.pwnedpasswords.com/range/';
const MAX_RESPONSE_BYTES = 256 * 1024;
const SUFFIX_LINE = /^([A-F0-9]{35}):([0-9]{1,15})$/;

// Only a five-hex SHA-1 prefix is sent if an explicit future environment opt-in
// is enabled. SHA-1 is the provider lookup index, never the password storage hash.
export function createPasswordBreachChecker({
  enabled = false, fetchImpl = (...args) => globalThis.fetch(...args), timeoutMs = 3000,
  maxBytes = MAX_RESPONSE_BYTES
} = {}) {
  return async password => {
    if (enabled !== true) return 'disabled';
    if (typeof password !== 'string' || !password) return 'unavailable';
    try {
      const full = createHash('sha1').update(password, 'utf8').digest('hex').toUpperCase();
      const prefix = full.slice(0,5), suffix = full.slice(5);
      const response = await fetchImpl(ENDPOINT+prefix,{
        method:'GET',
        headers:{'Accept':'text/plain','Add-Padding':'true','User-Agent':'DWYA-Password-Security/1.0'},
        redirect:'error',cache:'no-store',signal:AbortSignal.timeout(timeoutMs),
      });
      if(response.status!==200 || !/^text\/plain(?:;|$)/i.test(response.headers.get('content-type')||'') || !response.body) return 'unavailable';
      const reader=response.body.getReader();
      const decoder=new TextDecoder('utf-8',{fatal:true});
      let bytes=0, body='';
      try{
        for(;;){
          const {done,value}=await reader.read();if(done)break;
          bytes+=value.byteLength;
          if(bytes>maxBytes){await reader.cancel();return 'unavailable';}
          body+=decoder.decode(value,{stream:true});
        }
        body+=decoder.decode();
      }finally{reader.releaseLock();}
      const lines=body.split(/\r?\n/);
      if(lines.at(-1)==='')lines.pop();
      if(!lines.length)return 'unavailable';
      let compromised=false;
      for(const line of lines){
        const match=SUFFIX_LINE.exec(line);
        if(!match)return 'unavailable';
        const count=Number(match[2]);
        if(!Number.isSafeInteger(count))return 'unavailable';
        if(match[1]===suffix&&count>0)compromised=true; // zeroes are response padding
      }
      return compromised?'compromised':'safe';
    } catch {
      // Do not log provider URLs, password, prefix, complete hash or exception details.
      return 'unavailable';
    }
  };
}
