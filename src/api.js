const DEFAULT_TIMEOUT_MS = 15000;
export class ApiError extends Error {
  constructor(message, {status, code, retryAfter, sessionExpired = false} = {}) {
    super(message); this.name = 'ApiError'; this.status = status; this.code = code; this.retryAfter = retryAfter; this.sessionExpired = sessionExpired;
  }
}
export function retryDelay(value, now = Date.now()) {
  if (typeof value !== 'string' || !value.trim()) return undefined;
  const seconds = /^\d+$/.test(value.trim()) ? Number(value) : Math.ceil((Date.parse(value) - now) / 1000);
  return Number.isFinite(seconds) ? Math.min(86400, Math.max(1, seconds)) : undefined;
}
export function apiErrorMessage(error) {
  if (error?.status === 429) {
    const seconds = error.retryAfter;
    return seconds ? `Muitas tentativas. Aguarde ${seconds <= 60 ? seconds + ' segundos' : Math.ceil(seconds / 60) + ' minutos'} antes de tentar novamente.` : 'Muitas tentativas. Aguarde antes de tentar novamente.';
  }
  if (error?.code === 'TIMEOUT') return 'O servidor demorou a responder. Verifique sua conexão antes de tentar novamente.';
  if (error?.code === 'NETWORK') return 'Confira sua conexão e tente novamente.';
  if (error?.status >= 500) return 'Serviço temporariamente indisponível. Tente novamente mais tarde.';
  return error?.message || 'Não foi possível concluir. Tente novamente.';
}
export function requireOk(data) {
  if (!data || data.ok !== true) throw new ApiError('O servidor não confirmou a operação.', {code:'INVALID_RESPONSE'});
  return data;
}
export async function api(url, options = {}) {
  const {timeoutMs = DEFAULT_TIMEOUT_MS, signal, headers: inputHeaders, ...request} = options;
  const target = typeof url === 'string' && /^\/(?!\/)/.test(url) && !/[\\]/.test(url) ? url : null;
  if (!target) throw new ApiError('Endereço de serviço inválido.', {code:'INVALID_URL'});
  const controller = new AbortController();
  const cancel = () => controller.abort(signal?.reason);
  if(signal?.aborted)cancel();
  else signal?.addEventListener('abort', cancel, {once:true});
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const headers = new Headers(inputHeaders);
    if (!(request.body instanceof FormData) && request.body !== undefined && !headers.has('Content-Type')) headers.set('Content-Type','application/json');
    headers.set('Accept','application/json');
    const response = await fetch(target, {...request, headers, signal:controller.signal, credentials:'same-origin', redirect:'error'});
    const type = response.headers.get('content-type') || '';
    let data;
    if (/^application\/(?:[a-z0-9.+-]+\+)?json(?:\s*;|$)/i.test(type)) {
      try { data=await response.json(); } catch { /* Invalid JSON is never success. */ }
    }
    if (!response.ok) {
      const message = response.status >= 500 ? 'Serviço temporariamente indisponível.' :
        typeof data?.error === 'string' ? data.error.slice(0,500) : 'Não foi possível concluir. Tente novamente.';
      throw new ApiError(message,{status:response.status, code:typeof data?.code==='string'?data.code:undefined,retryAfter:retryDelay(response.headers.get('Retry-After'))});
    }
    if (!data || typeof data !== 'object' || Array.isArray(data) || typeof data.error === 'string') throw new ApiError('O servidor retornou uma resposta inesperada.', {status:response.status,code:'INVALID_RESPONSE'});
    return data;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (signal?.aborted) throw new ApiError('Operação cancelada.', {code:'CANCELLED'});
    if (controller.signal.aborted) throw new ApiError('Tempo limite da operação atingido.', {code:'TIMEOUT'});
    throw new ApiError('Não foi possível conectar.', {code:'NETWORK'});
  } finally {
    clearTimeout(timer); signal?.removeEventListener('abort',cancel);
  }
}
export async function assertBoundSession(expectedCsrf, signal) {
  if (typeof expectedCsrf !== "string" || !expectedCsrf) throw new ApiError("Confirme sua sessão antes de continuar.", {code:"SESSION_CHANGED",sessionExpired:true});
  let session;
  try { session=await api('/api/me',{cache:'no-store',signal}); }
  catch(error) { if(error.status===401)error.sessionExpired=true; throw error; }
  if (typeof session.csrf !== 'string' || !session.csrf) throw new ApiError('Não foi possível confirmar sua sessão.', {code:'INVALID_RESPONSE'});
  if (session.csrf !== expectedCsrf) throw new ApiError('A sessão mudou. Entre novamente.', {code:'SESSION_CHANGED',sessionExpired:true});
  return session;
}
export async function readBoundSession(url, options = {}) {
  const {expectedCsrf,...request}=options;
  await assertBoundSession(expectedCsrf,request.signal);
  const result=await api(url,request);
  await assertBoundSession(expectedCsrf,request.signal);
  return result;
}
export async function adminMutation(url, options = {}) {
  const {expectedCsrf,...request}=options;
  await assertBoundSession(expectedCsrf,request.signal);
  const headers=new Headers(request.headers);
  headers.set('x-csrf-token',expectedCsrf);
  return api(url,{...request,headers});
}
