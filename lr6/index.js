const express = require('express');
const path = require('path');
const { createRemoteJWKSet, jwtVerify } = require('jose');
const { getConfig } = require('../shared/auth0Config');

const cfg = getConfig();
const app = express();
const port = 3000;
const REDIRECT_URI = `http://localhost:${port}/callback`;

const JWKS = createRemoteJWKSet(new URL(`${cfg.issuerBaseUrl}/.well-known/jwks.json`));

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/login', (req, res) => {
  const params = new URLSearchParams({
    client_id: cfg.clientId,
    redirect_uri: REDIRECT_URI,
    response_type: 'code',
    response_mode: 'query',
    scope: 'openid profile email offline_access',
    audience: cfg.apiAudience,
  });
  res.redirect(`${cfg.issuerBaseUrl}/authorize?${params.toString()}`);
});

app.get('/callback', async (req, res) => {
  const { code, error, error_description } = req.query;
  if (error) {
    return res.status(400).send(`SSO Error: ${error} — ${error_description || ''}`);
  }
  if (!code) {
    return res.status(400).send('Missing code parameter.');
  }

  try {
    const tokenRes = await fetch(`${cfg.issuerBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        code,
        redirect_uri: REDIRECT_URI,
      }),
    });
    const tokenData = await tokenRes.json();
    if (!tokenRes.ok) {
      return res.status(tokenRes.status).json(tokenData);
    }

    const { payload } = await jwtVerify(tokenData.access_token, JWKS, {
      issuer: `${cfg.issuerBaseUrl}/`,
      audience: cfg.apiAudience,
    });

    res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>Callback</title>
  <style>
    html, body { height: 100%; margin: 0; font-family: Arial, Helvetica, sans-serif; }
    body { display: grid; place-items: center; background-color: #3a3a3a; }
    #main-holder {
      width: 440px; padding: 28px 32px; background: #fff; border-radius: 7px;
      box-shadow: 0 0 5px 2px #000; display: grid; gap: 12px;
    }
    h2 { margin: 0; text-align: center; font-size: 20px; }
    .info { font-size: 13px; word-break: break-all; line-height: 1.5; }
    a.btn {
      display: block; text-align: center; padding: 10px; background: #3a3a3a;
      color: #fff; text-decoration: none; border-radius: 5px; font-weight: bold;
    }
  </style>
</head>
<body>
  <main id="main-holder">
    <h2>Authenticated</h2>
    <div class="info">
      <b>Code:</b> ${String(code).slice(0, 24)}...<br/>
      <b>User (sub):</b> ${payload.sub}<br/>
      <b>Audience:</b> ${Array.isArray(payload.aud) ? payload.aud.join(', ') : payload.aud}<br/>
      <b>Expires in:</b> ${tokenData.expires_in}s<br/>
      <b>Access Token:</b> ${tokenData.access_token.slice(0, 64)}...
    </div>
    <a class="btn" href="/logout">Logout</a>
  </main>
</body>
</html>`);
  } catch (err) {
    console.error('Callback error:', err.message);
    res.status(500).send(`Token exchange error: ${err.message}`);
  }
});

app.get('/logout', (req, res) => {
  const params = new URLSearchParams({
    client_id: cfg.clientId,
    returnTo: `http://localhost:${port}`,
  });
  res.redirect(`${cfg.issuerBaseUrl}/v2/logout?${params.toString()}`);
});

app.listen(port, () => {
  console.log(`Server listening on http://localhost:${port}`);
});
