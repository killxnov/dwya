// Usernames are also public URL segments. Keep route names out of the namespace.
export const USERNAME_MAX = 14;
const reserved = new Set(['.', '..', 'admin', 'gerenciar-site', 'api', 'media', 'assets', 'images', 'fonts', 'uploads', 'login', 'signin', 'logout', 'signup', 'perfil', 'profile', 'favicon.svg', 'index.html', 'robots.txt', 'sitemap.xml', 'recuperar-senha', 'privacidade', 'termos']);
const allowed = /^[A-Za-z0-9_.]+$/;
const legacy = /^[a-z0-9][a-z0-9_.-]{0,39}$/;

export function usernameError(value) {
  const name = typeof value === 'string' ? value.trim() : '';
  if (name.length < 1 || name.length > USERNAME_MAX) return 'O nome de usuário precisa ter de 1 a 14 caracteres.';
  if (!allowed.test(name)) return 'Use apenas letras sem acento, números, ponto (.) ou sublinhado (_).';
  if (reserved.has(name.toLowerCase())) return 'Escolha um nome que não seja reservado.';
  return '';
}

export function isLegacyUsername(name) {
  return typeof name === 'string' && legacy.test(name) && !reserved.has(name);
}
