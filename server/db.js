import { DatabaseSync } from 'node:sqlite';
import { randomUUID } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import path from 'node:path';
import { initialProfile } from './schema.js';
export const dataDir = path.resolve(process.env.DATA_DIR || './data');
mkdirSync(path.join(dataDir, 'uploads'), { recursive: true });
export const db = new DatabaseSync(path.join(dataDir, 'profile.sqlite'));
db.exec(`PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS profiles (id INTEGER PRIMARY KEY CHECK(id=1), published TEXT NOT NULL, draft TEXT NOT NULL, updated_at TEXT NOT NULL, draft_revision TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY CHECK(id=1), email TEXT UNIQUE NOT NULL, password TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (token TEXT PRIMARY KEY, csrf TEXT NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS login_attempts (key TEXT PRIMARY KEY, attempts INTEGER NOT NULL, expires INTEGER NOT NULL);`);
if(!db.prepare('PRAGMA table_info(profiles)').all().some(column=>column.name==='draft_revision')){
 db.exec("ALTER TABLE profiles ADD COLUMN draft_revision TEXT NOT NULL DEFAULT ''");
}
db.prepare("UPDATE profiles SET draft_revision=? WHERE draft_revision=''").run(randomUUID());
db.prepare('INSERT OR IGNORE INTO profiles (id,published,draft,updated_at,draft_revision) VALUES (1, ?, ?, ?, ?)').run(JSON.stringify(initialProfile), JSON.stringify(initialProfile), new Date().toISOString(),randomUUID());
export function readProfile(draft = false) { const row = db.prepare('SELECT * FROM profiles WHERE id=1').get(); return { profile: JSON.parse(draft ? row.draft : row.published), updatedAt: row.updated_at, ...(draft ? {revision:row.draft_revision} : {}) }; }
