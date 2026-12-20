# Лабораторна робота 6 — вхід через сторінку Auth0 (Authorization Code flow)

`token_auth_sso/` — застосунок лаби 4, де форму входу замінено редиректом на `https://kpi.eu.auth0.com/authorize`
(`response_type=code`, `response_mode=query`, `state`, PKCE). Повернення (`/?code=…&state=…`) обробляється сервером:
обмін коду на токени (authorization_code grant). Адреса повернення — `http://localhost:3000` (інші порти Auth0 відхиляє).

```bash
npm install
cp .env.example .env   # AUTH0_CLIENT_ID / AUTH0_CLIENT_SECRET
npm start              # http://localhost:3000
```
