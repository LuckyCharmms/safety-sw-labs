# Лабораторна робота 1 — основні методи авторизації

Застосунки `basic_auth`, `forms_auth`, `token_auth` скопійовано з
https://github.com/Kreolwolf1/auth_examples (у них змінено лише порт: `process.env.PORT || 3000`).
`token_jwt_auth` — модифікований `token_auth`: замість випадкового UUID-токена з `sessions.json`
сервер видає підписаний JWT (HS256, `jsonwebtoken`) і перевіряє його підпис і термін дії.

```bash
npm install
npm run basic     # http://localhost:3000, логін DateArt / 2408
npm run forms     # Login / Password
npm run token     # Login / Password
JWT_SECRET=my-secret npm run jwt
```

Інший порт: `PORT=3001 npm run jwt`. Термін дії JWT: `JWT_EXPIRES_IN=15m` (за замовчуванням `1h`).
Звіт — у `report/`.
