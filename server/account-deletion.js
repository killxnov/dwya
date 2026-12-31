import { authServiceStatus } from './auth.js';

const isAccountId = id => typeof id === 'string' && /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id);
const isStorageSegment = name => typeof name === 'string' &&
  name.length > 0 && name !== '.' && name !== '..' && !/[\/\\\u0000-\u001f\u007f]/u.test(name);

export async function verifyDeletionPassword(client, user, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body) ||
      Object.keys(body).length !== 1 || !Object.hasOwn(body, 'password') ||
      typeof body.password !== 'string' || !body.password || body.password.length > 256) return 400;
  if (!isAccountId(user?.id) || !user.email_confirmed_at || typeof user.email !== 'string' || !user.email) return 401;

  try {
    // Use a new client: revoking its local reauthentication session must not log out the active browser.
    const { data, error } = await client.auth.signInWithPassword({ email: user.email, password: body.password });
    if (error) return authServiceStatus(error) || 401;
    if (!data?.session) return 401;
    const verified = data.user?.id === user.id && Boolean(data.user.email_confirmed_at);
    const { error: logoutError } = await client.auth.signOut({ scope: 'local' });
    if (logoutError) return authServiceStatus(logoutError) || 503;
    return verified ? 0 : 401;
  } catch {
    return 503;
  }
}

export async function deleteAccountData(admin, userId, {ensureActive=async()=>{}}={}) {
  if (!isAccountId(userId)) throw new Error('Invalid account identity');
  const pageSize = 100;
  let remainingPages = 512;
  let bucket;

  async function drain(prefix, depth) {
    if (depth > 32) throw new Error('Account storage cleanup failed');
    let previousNames;
    for (;;) {
      if (--remainingPages < 0) throw new Error('Account storage cleanup incomplete');
      // Removing as we page shifts subsequent rows forward; always re-read the first page.
      await ensureActive();
      const { data, error } = await bucket.list(prefix, {
        limit: pageSize, offset: 0, sortBy: { column: 'name', order: 'asc' },
      });
      if (error || !Array.isArray(data) || data.length > pageSize) throw new Error('Account storage cleanup failed');
      if (!data.length) return;
      if (data.some(entry => !isStorageSegment(entry?.name))) throw new Error('Invalid account storage path');
      const names = JSON.stringify(data.map(({ name }) => name));
      if (previousNames === names) throw new Error('Account storage cleanup made no progress');
      previousNames = names;
      const files = data.filter(entry => entry.id !== null).map(({ name }) => prefix + '/' + name);
      if (files.length) {
        await ensureActive();
        const { error: removalError } = await bucket.remove(files);
        if (removalError) throw new Error('Account storage cleanup failed');
      }
      for (const { name } of data.filter(entry => entry.id === null)) await drain(prefix + '/' + name, depth + 1);
    }
  }

  try {
    for(const bucketName of ['profile-images-staging','profile-images']) { bucket = admin.storage.from(bucketName); await drain(userId, 0); }
  } catch {
    throw new Error('Account storage cleanup did not finish');
  }
  try {
    await ensureActive();
    const { error } = await admin.auth.admin.deleteUser(userId, false);
    if (error) throw new Error();
  } catch {
    throw new Error('Account deletion failed');
  }
}
