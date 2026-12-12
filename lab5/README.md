# Лабораторна робота 5 — перевірка підпису JWT і шифрування payload

`token_auth_verify/` — застосунок лаби 4 + перевірка підпису RS256 за публічним ключем `https://kpi.eu.auth0.com/pem`
(бібліотека `jose`) + шифрування токена (JWE, A256GCM) для максимального балу.

```bash
npm install
cp .env.example .env     # AUTH0_CLIENT_ID / AUTH0_CLIENT_SECRET, TOKEN_ENCRYPTION_KEY
npm start                # ENCRYPT_TOKENS=true; з false — лише перевірка підпису
```
`forge_tokens.js` формує підроблені токени для перевірки підпису. Звіт — у `report/`.
