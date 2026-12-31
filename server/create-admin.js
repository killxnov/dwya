import { db } from './db.js';
import { hashPassword } from './auth.js';
import { isAllowedAdminPassword } from './accounts.js';
const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
const password = process.env.ADMIN_PASSWORD;
if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !isAllowedAdminPassword(password)) {
  console.error('Defina ADMIN_EMAIL e ADMIN_PASSWORD (ao menos 15 caracteres, ate 72 bytes UTF-8, nao comum) no .env ou no ambiente.'); process.exit(1);
}
if (db.prepare('SELECT id FROM admins').get() && !process.argv.includes('--reset')) {
  console.error('Já existe um proprietário. Use npm run admin:create -- --reset para substituir a conta e revogar sessões.'); process.exit(1);
}
const hash = await hashPassword(password);
db.exec('BEGIN IMMEDIATE');
try { db.prepare('INSERT INTO admins VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET email=excluded.email,password=excluded.password').run(email, hash); db.exec('DELETE FROM sessions; COMMIT'); } catch(e) { db.exec('ROLLBACK'); throw e; }
console.log('Proprietário configurado. Remova ADMIN_PASSWORD do ambiente e entre em /admin.');
db.close();
