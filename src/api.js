export async function api(url, options = {}) {
  const response = await fetch(url, { ...options, headers: { ...(options.body instanceof FormData ? {} : {'Content-Type':'application/json'}), ...options.headers } });
  const data = await response.json().catch(()=>({error:'O servidor retornou uma resposta inesperada.'}));
  if (!response.ok) {
    const error = new Error(data.error || 'Não foi possível concluir. Tente novamente.');
    error.status = response.status;
    throw error;
  }
  return data;
}

// This nonce prevents cross-site writes; only the HttpOnly cookie authenticates a request.
export async function adminMutation(url, options) {
  const { csrf } = await api('/api/me', { cache: 'no-store' });
  if (typeof csrf !== 'string' || !csrf) throw new Error('Não foi possível confirmar sua sessão. Tente novamente.');
  return api(url, { ...options, headers: { ...options.headers, 'x-csrf-token': csrf } });
}
