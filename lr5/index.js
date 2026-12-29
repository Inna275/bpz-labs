const express = require('express');
const bodyParser = require('body-parser');
const crypto = require('crypto');
const path = require('path');
const { createRemoteJWKSet, jwtVerify, EncryptJWT, jwtDecrypt } = require('jose');
const { getConfig } = require('../shared/auth0Config');

const cfg = getConfig();
const app = express();
const port = 3000;

app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));

const JWKS = createRemoteJWKSet(new URL(`${cfg.issuerBaseUrl}/.well-known/jwks.json`));
const JWE_SECRET = crypto
  .createHash('sha256')
  .update(process.env.JWE_SECRET || cfg.clientSecret)
  .digest();

async function verifyAuth0Jwt(accessToken) {
  return jwtVerify(accessToken, JWKS, {
    issuer: `${cfg.issuerBaseUrl}/`,
    audience: cfg.apiAudience,
    algorithms: ['RS256'],
  });
}

async function encryptPayloadAsJWE(payloadObj) {
  return new EncryptJWT(payloadObj)
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', cty: 'JWT' })
    .setIssuedAt()
    .setExpirationTime('1h')
    .encrypt(JWE_SECRET);
}

async function decryptJWE(jweToken) {
  return jwtDecrypt(jweToken, JWE_SECRET);
}

app.use(async (req, res, next) => {
  const authHeader = req.get('Authorization');
  req.verifiedUser = null;
  req.authError = null;

  if (authHeader) {
    const rawToken = authHeader.startsWith('Bearer ')
      ? authHeader.slice(7).trim()
      : authHeader.trim();

    try {
      let auth0AccessToken = rawToken;
      let wasEncryptedJWE = false;

      if (rawToken.split('.').length === 5) {
        const decrypted = await decryptJWE(rawToken);
        auth0AccessToken = decrypted.payload.auth0_access_token;
        wasEncryptedJWE = true;
      }

      const { payload, protectedHeader } = await verifyAuth0Jwt(auth0AccessToken);
      req.verifiedUser = {
        sub: payload.sub,
        iss: payload.iss,
        aud: payload.aud,
        exp: payload.exp,
        alg: protectedHeader.alg,
        kid: protectedHeader.kid,
        jweEncryptedPayload: wasEncryptedJWE,
      };
    } catch (err) {
      req.authError = err.message;
      console.error('Token verification failed:', err.message);
    }
  }

  next();
});

app.get('/', (req, res) => {
  if (req.verifiedUser) {
    return res.json({
      status: 'JWT signature verified (RS256 via JWKS)',
      user: req.verifiedUser,
      logout: 'http://localhost:3000/logout',
    });
  }
  if (req.get('Authorization') && req.authError) {
    return res.status(401).json({ error: `Invalid token: ${req.authError}` });
  }
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => {
  res.redirect('/');
});

app.post('/api/login', async (req, res) => {
  const { login, password } = req.body;
  try {
    const authRes = await fetch(`${cfg.issuerBaseUrl}/oauth/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'password',
        username: login,
        password,
        audience: cfg.apiAudience,
        scope: 'openid profile email',
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
      }),
    });
    const tokenData = await authRes.json();
    if (!authRes.ok) {
      return res.status(401).json({ error: tokenData.error_description || 'Invalid credentials' });
    }

    const verified = await verifyAuth0Jwt(tokenData.access_token);
    const encryptedJWE = await encryptPayloadAsJWE({
      sub: verified.payload.sub,
      email: login,
      auth0_access_token: tokenData.access_token,
    });

    return res.json({
      token: encryptedJWE,
      jwt_alg: verified.protectedHeader.alg,
      jwt_kid: verified.protectedHeader.kid,
      jwe_parts: encryptedJWE.split('.').length,
    });
  } catch (err) {
    console.error('Login error:', err.message);
    return res.status(401).json({ error: err.message });
  }
});

app.listen(port, () => {
  console.log(`Server listening on http://localhost:${port}`);
});
