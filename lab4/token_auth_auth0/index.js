const express = require('express');
const path = require('path');

const port = process.env.PORT || 3000;
const DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const CLIENT_SECRET = process.env.AUTH0_CLIENT_SECRET;
const AUDIENCE = process.env.AUTH0_AUDIENCE;
const REALM = process.env.AUTH0_REALM || 'Username-Password-Authentication';
const REFRESH_BEFORE_SECONDS = Number(process.env.REFRESH_BEFORE_SECONDS || 300);

for (const [name, value] of Object.entries({ DOMAIN, CLIENT_ID, CLIENT_SECRET, AUDIENCE })) {
    if (!value) {
        console.error(`Не задано AUTH0_${name}: скопіюйте .env.example у .env і заповніть`);
        process.exit(1);
    }
}

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

async function auth0Post(endpoint, fields) {
    const response = await fetch(`https://${DOMAIN}${endpoint}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(fields),
    });
    const text = await response.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch (e) { data = { error_description: text }; }
    return { status: response.status, data };
}

function decodeJwt(token) {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
}

function tokenResponse(tokens, previousRefreshToken) {
    const claims = decodeJwt(tokens.access_token);
    return {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token || previousRefreshToken,
        expires_in: tokens.expires_in,
        expires_at: claims.exp,
    };
}

function passwordLogin(email, password) {
    return auth0Post('/oauth/token', {
        grant_type: 'http://auth0.com/oauth/grant-type/password-realm',
        realm: REALM,
        username: email,
        password,
        audience: AUDIENCE,
        scope: 'openid profile email offline_access',
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
    });
}

function refreshTokens(refreshToken) {
    return auth0Post('/oauth/token', {
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
    });
}

let managementCache = { token: null, exp: 0 };

async function managementToken() {
    if (managementCache.token && managementCache.exp - 60 > Date.now() / 1000) {
        return managementCache.token;
    }
    const { status, data } = await auth0Post('/oauth/token', {
        grant_type: 'client_credentials',
        audience: AUDIENCE,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
    });
    if (status !== 200) {
        throw new Error(data.error_description || 'Не вдалося отримати токен Management API');
    }
    managementCache = { token: data.access_token, exp: decodeJwt(data.access_token).exp };
    return managementCache.token;
}

async function createUser(email, password) {
    const token = await managementToken();
    const response = await fetch(`https://${DOMAIN}/api/v2/users`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, connection: REALM, email_verified: false }),
    });
    return { status: response.status, data: await response.json() };
}

async function userInfo(accessToken) {
    const response = await fetch(`https://${DOMAIN}/userinfo`, {
        headers: { Authorization: `Bearer ${accessToken}` },
    });
    return { status: response.status, data: response.ok ? await response.json() : null };
}

app.use(async (req, res, next) => {
    const header = req.get('Authorization');
    if (!header) {
        return next();
    }

    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ error: 'invalid_header' });
    }

    let claims;
    try {
        claims = decodeJwt(token);
    } catch (e) {
        return res.status(401).json({ error: 'invalid_token' });
    }

    const remaining = claims.exp - Math.floor(Date.now() / 1000);
    if (remaining <= 0) {
        console.log('Токен прострочено');
        return res.status(401).json({ error: 'token_expired' });
    }

    const info = await userInfo(token);
    if (info.status !== 200) {
        console.log('Auth0 відхилив токен, статус', info.status);
        return res.status(401).json({ error: 'invalid_token' });
    }

    req.user = info.data;
    req.tokenClaims = claims;
    req.tokenRemaining = remaining;
    next();
});

app.get('/', (req, res) => {
    if (req.user) {
        return res.json({
            username: req.user.name || req.user.email,
            email: req.user.email,
            sub: req.user.sub,
            expiresAt: new Date(req.tokenClaims.exp * 1000).toISOString(),
            remainingSeconds: req.tokenRemaining,
            logout: `http://localhost:${port}/logout`,
        });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => {
    res.redirect('/');
});

app.get('/api/config', (req, res) => {
    res.json({ refreshBeforeSeconds: REFRESH_BEFORE_SECONDS });
});

app.post('/api/login', async (req, res) => {
    const { login, password } = req.body;
    if (!login || !password) {
        return res.status(400).json({ error: 'login_and_password_required' });
    }

    const { status, data } = await passwordLogin(login, password);
    if (status !== 200) {
        console.log('Вхід не вдався:', data.error, data.error_description);
        return res.status(status === 403 ? 401 : 502).json({ error: data.error, message: data.error_description });
    }

    console.log('Auth0 видав токени для', login);
    res.json(tokenResponse(data));
});

app.post('/api/refresh', async (req, res) => {
    const { refresh_token: refreshToken } = req.body;
    if (!refreshToken) {
        return res.status(400).json({ error: 'refresh_token_required' });
    }

    const { status, data } = await refreshTokens(refreshToken);
    if (status !== 200) {
        console.log('Оновлення токена не вдалося:', data.error, data.error_description);
        return res.status(401).json({ error: data.error, message: data.error_description });
    }

    console.log('Токен оновлено через refresh_token');
    res.json(tokenResponse(data, refreshToken));
});

app.post('/api/register', async (req, res) => {
    const { login, password } = req.body;
    if (!login || !password) {
        return res.status(400).json({ error: 'login_and_password_required' });
    }

    try {
        const { status, data } = await createUser(login, password);
        if (status !== 201) {
            console.log('Створення користувача не вдалося:', status, data.message);
            return res.status(status === 409 ? 409 : 400).json({ error: data.error, message: data.message });
        }
        console.log('Створено користувача', data.user_id);
        res.status(201).json({ user_id: data.user_id, email: data.email });
    } catch (e) {
        res.status(502).json({ error: 'auth0_unavailable', message: e.message });
    }
});

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`);
});
