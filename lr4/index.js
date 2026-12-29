const express = require('express');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const path = require('path');
const { getConfig, getManagementToken } = require('../shared/auth0Config');

const cfg = getConfig();
const app = express();
const port = 3000;
const REFRESH_THRESHOLD_SEC = 300;

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const refreshStore = new Map();

async function auth0PasswordLogin(email, password) {
  const res = await fetch(`${cfg.issuerBaseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'password',
      username: email,
      password,
      audience: cfg.apiAudience,
      scope: 'openid profile email offline_access',
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error_description || data.error || 'Authentication failed');
  }
  return data;
}

async function auth0RefreshToken(refreshToken) {
  const res = await fetch(`${cfg.issuerBaseUrl}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
    }),
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error_description || data.error || 'Refresh failed');
  }
  return data;
}

app.use(async (req, res, next) => {
  const authHeader = req.get('Authorization');
  req.user = null;
  req.refreshedToken = null;

  if (authHeader) {
    const token = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : authHeader.trim();

    const decoded = jwt.decode(token);
    if (decoded && decoded.sub) {
      const nowSec = Math.floor(Date.now() / 1000);
      const timeLeftSec = (decoded.exp || 0) - nowSec;
      const forceRefresh = req.query.forceRefresh === '1';

      if ((timeLeftSec < REFRESH_THRESHOLD_SEC || forceRefresh) && refreshStore.has(decoded.sub)) {
        try {
          const refreshed = await auth0RefreshToken(refreshStore.get(decoded.sub));
          req.refreshedToken = refreshed.access_token;
          if (refreshed.refresh_token) {
            refreshStore.set(decoded.sub, refreshed.refresh_token);
          }
          const newDecoded = jwt.decode(refreshed.access_token);
          req.user = {
            sub: newDecoded.sub,
            exp: newDecoded.exp,
            timeLeftSec: newDecoded.exp - Math.floor(Date.now() / 1000),
            refreshed: true,
          };
          return next();
        } catch (err) {
          console.error('Token refresh error:', err.message);
        }
      }

      if (timeLeftSec > 0) {
        req.user = {
          sub: decoded.sub,
          exp: decoded.exp,
          timeLeftSec,
          refreshed: false,
        };
      }
    }
  }

  next();
});

app.get('/', (req, res) => {
  if (req.user) {
    return res.json({
      username: req.user.sub,
      exp: req.user.exp,
      timeLeftSec: req.user.timeLeftSec,
      refreshed: req.user.refreshed,
      newToken: req.refreshedToken,
      logout: 'http://localhost:3000/logout',
    });
  }
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => {
  res.redirect('/');
});

app.post('/api/login', async (req, res) => {
  const { login, password } = req.body;
  try {
    const tokenData = await auth0PasswordLogin(login, password);
    const decoded = jwt.decode(tokenData.access_token);
    if (decoded && decoded.sub && tokenData.refresh_token) {
      refreshStore.set(decoded.sub, tokenData.refresh_token);
    }
    return res.json({
      token: tokenData.access_token,
      expires_in: tokenData.expires_in,
      has_refresh_token: Boolean(tokenData.refresh_token),
    });
  } catch (err) {
    console.error('Login failed:', err.message);
    return res.status(401).json({ error: err.message });
  }
});

app.post('/api/register', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required' });
  }
  try {
    const mgmt = await getManagementToken(cfg);
    const createRes = await fetch(`${cfg.issuerBaseUrl}/api/v2/users`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mgmt.access_token}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email,
        password,
        connection: 'Username-Password-Authentication',
        email_verified: true,
      }),
    });
    const data = await createRes.json();
    if (!createRes.ok) {
      return res.status(createRes.status).json({ error: data.message || 'User creation failed' });
    }
    return res.status(201).json({ user_id: data.user_id, email: data.email });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
});

app.listen(port, () => {
  console.log(`Server listening on http://localhost:${port}`);
});
