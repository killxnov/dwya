import { pathToFileURL } from 'node:url';
import { createClient } from '@supabase/supabase-js';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const BUCKETS = ['profile-images-staging', 'profile-images'];
const PRUNE_KEYS = ['intents', 'sessions', 'windows', 'logs', 'tombstones'];
function claimValid(row) {
  if (!row || typeof row !== 'object' || !UUID.test(row.owner_id)) return false;
  const [owner, file, ...extra] = typeof row.name === 'string' ? row.name.split('/') : [];
  return extra.length === 0 && owner === row.owner_id && typeof file === 'string' &&
    file.endsWith('.webp') && UUID.test(file.slice(0, -5));
}
async function rpc(client, name, args = {}) {
  const result = await client.rpc(name, args);
  if (!result || result.error) throw new Error('Maintenance RPC failed');
  return result.data;
}

// The database claims only stale, unreferenced objects atomically. Once claimed,
// new references are blocked until the ledger is released. Never accept arbitrary paths.
export async function runMaintenance(client, { limit = 20, prune = false } = {}) {
  if (!Number.isInteger(limit) || limit < 1 || limit > 100 || typeof prune !== 'boolean')
    throw new Error('Invalid maintenance options');
  const rows = await rpc(client, 'dwya_claim_media_gc', { p_limit: limit });
  if (!Array.isArray(rows) || rows.length > limit || !rows.every(claimValid) ||
      new Set(rows.map(row => row.name)).size !== rows.length)
    throw new Error('Invalid maintenance claims');
  const summary = { claimed: rows.length, released: 0, retry: 0, pruned: null };
  for (const row of rows) {
    try {
      for (const bucket of BUCKETS) {
        const result = await client.storage.from(bucket).remove([row.name]);
        if (!result || result.error) throw new Error('Storage cleanup failed');
      }
      // SQL checks both storage catalogs and references again; FALSE is retry, not success.
      if (await rpc(client, 'dwya_release_media', { p_owner: row.owner_id, p_name: row.name }) !== true)
        throw new Error('Ledger release not confirmed');
      summary.released++;
    } catch {
      // Leave the database claim intact: the bounded next run can retry.
      summary.retry++;
    }
  }
  if (prune) {
    const data = await rpc(client, 'dwya_prune_security_state');
    if (!data || !PRUNE_KEYS.every(key => Number.isSafeInteger(data[key]) && data[key] >= 0 && data[key] <= 1000))
      throw new Error('Invalid prune response');
    summary.pruned = Object.fromEntries(PRUNE_KEYS.map(key => [key, data[key]]));
  }
  return summary;
}

// Only a disposable DWYA loopback stack is permitted from this checkout.
// Live activation, retention and scheduler require a separate release approval.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const origin = 'http://127.0.0.1:55561';
    if (process.argv.length !== 3 || process.argv[2] !== '--disposable-local-only' ||
        process.env.DWYA_DISPOSABLE_STACK !== 'true' || process.env.DWYA_TEST_SUPABASE_URL !== origin ||
        !process.env.DWYA_TEST_SECRET_KEY) throw new Error('Explicit disposable opt-in required');
    const safeFetch = (input, init) => {
      const target = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
      if (target.origin !== origin) throw new Error('Network target outside the disposable stack');
      return fetch(input, { ...init, redirect: 'error' });
    };
    const client = createClient(origin, process.env.DWYA_TEST_SECRET_KEY, {
      global: { fetch: safeFetch }, auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
    });
    const result = await runMaintenance(client, { prune: true });
    console.log(JSON.stringify(result));
    if (result.retry) process.exitCode = 1;
  } catch {
    console.error('Security maintenance did not complete. Review the isolated stack.');
    process.exitCode = 1;
  }
}
