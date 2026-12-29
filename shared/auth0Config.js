const path = require('path');
const dotenv = require('dotenv');

dotenv.config({ path: path.resolve(__dirname, '..', '.env') });

function getConfig() {
  const domain = (process.env.AUTH0_DOMAIN || '').replace(/^https?:\/\//, '').replace(/\/$/, '');
  const clientId = process.env.AUTH0_CLIENT_ID || '';
  const clientSecret = process.env.AUTH0_CLIENT_SECRET || '';
  const apiAudience = process.env.AUTH0_API_AUDIENCE || 'https://bpz-api';
  const userEmail = process.env.USER_EMAIL || '';
  const userPassword = process.env.USER_PASSWORD || 'StrongPassword123!';
  const userNewPassword = process.env.USER_NEW_PASSWORD || 'NewStrongPassword456!';

  const missing = [];
  if (!domain || domain.includes('your-tenant')) missing.push('AUTH0_DOMAIN');
  if (!clientId || clientId.includes('your_client_id')) missing.push('AUTH0_CLIENT_ID');
  if (!clientSecret || clientSecret.includes('your_client_secret')) missing.push('AUTH0_CLIENT_SECRET');

  if (missing.length > 0) {
    console.error(`Missing env variables: ${missing.join(', ')}`);
    process.exit(1);
  }

  return {
    domain,
    issuerBaseUrl: `https://${domain}`,
    mgmtAudience: `https://${domain}/api/v2/`,
    apiAudience,
    clientId,
    clientSecret,
    userEmail,
    userPassword,
    userNewPassword,
  };
}

async function getManagementToken(cfg) {
  const res = await fetch(`${cfg.issuerBaseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      audience: cfg.mgmtAudience,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(`Management token error (${res.status}): ${JSON.stringify(data)}`);
  }
  return data;
}

module.exports = {
  getConfig,
  getManagementToken,
};
