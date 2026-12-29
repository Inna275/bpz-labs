# BPZ OAuth2 Labs (LR4–LR6)

- `lr4/` — Auth0 Password Grant, user registration (`POST /api/register`), token expiration check & auto-refresh (`refresh_token` grant).
- `lr5/` — RS256 JWT signature verification via Auth0 JWKS (`jose`) + JWE (`A256GCM`) payload encryption.
- `lr6/` — Auth0 Universal Login SSO redirect (`/authorize`) + `/callback` (`authorization_code` grant).

## Setup
```bash
cp .env.example .env
npm install
npm run lr4 # or lr5 / lr6
```
