# Лабораторна робота 4 — token_auth з авторизацією через Auth0

`token_auth_auth0/` — модифікований `lab1/token_auth`: вхід (password grant), створення користувача,
перевірка терміну дії токена та оновлення за refresh-token. Секрети — у `.env` (див. `.env.example`).

```bash
npm install
cp .env.example .env   # заповнити AUTH0_CLIENT_ID / AUTH0_CLIENT_SECRET
npm start
```
Для швидкої демонстрації оновлення: `REFRESH_BEFORE_SECONDS=86380 npm start` (токен діє 86400 с).
