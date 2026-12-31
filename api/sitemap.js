import { loadPublicProfile } from '../server/cloud.js';
import { createSitemapHandler } from '../server/sitemap.js';
export default createSitemapHandler(loadPublicProfile);
