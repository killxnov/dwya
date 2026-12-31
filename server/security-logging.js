import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';

const METHODS = new Set(['GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS']);
// Route templates are static developer-defined Express path patterns, never originalUrl/path/query.
const ROUTES = new Set([
 '/api/auth/register','/api/auth/verify','/api/auth/resend','/api/auth/recovery/request',
 '/api/auth/recovery/reset','/api/login','/api/me','/api/logout',
 '/api/admin/overview','/api/admin/mfa/status','/api/admin/mfa/enroll','/api/admin/mfa/challenge',
 '/api/admin/mfa/verify','/api/profile-settings','/api/profile-settings/account',
 '/api/profile-settings/publish','/api/profile-settings/upload','/api/profile-settings/media/:owner/:file',
 '/api/profile-settings/export','/api/reports','/api/admin/reports',
 '/api/auth/age','/api/auth/age/review','/api/profile-settings/supervision','/api/profile-settings/supervision/tick',
 '/api/profile-settings/supervision/:childId/control','/api/profile-settings/supervision/review','/api/admin/age-reviews','/api/admin/age-reviews/:ownerId/decision',
 '/api/admin/reports/:id/detail','/api/admin/reports/:id/decision','/api/admin/reports/:id/appeal-decision',
 '/api/profile-settings/moderation','/api/profile-settings/moderation/:id/appeal'
]);
export function securityRequestLog({ write = event => console.info(JSON.stringify(event)), now = () => performance.now(), wallTime = () => Date.now(), id = randomUUID } = {}) {
 return (req, res, next) => {
  const requestId = id();
  const started = now();
  res.setHeader('X-Request-ID',requestId);
  res.once('finish',()=>{
   const route = req.route?.path;
   // Exclude public profile traffic, assets, and unknown paths; no request or user fields.
   if (!ROUTES.has(route)) return;
   const method = METHODS.has(req.method) ? req.method : 'OTHER';
   const status = Number.isInteger(res.statusCode) && res.statusCode >= 100 && res.statusCode <= 599 ? res.statusCode : 500;
   // A successful read should not create a log record at scale.
   if (status < 400 && ['GET','HEAD','OPTIONS'].includes(method)) return;
   const elapsed = Math.min(300000,Math.max(0,Math.round(now()-started)));
   const event={event:'security_request',timestamp:new Date(wallTime()).toISOString(),requestId,method,route,status,durationMs:elapsed};
   try { write(event); } catch { /* logging sinks cannot destabilize ordinary HTTP responses */ }
  });
  next();
 };
}
