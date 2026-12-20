const crypto = require('crypto');
const express = require('express');
const path = require('path');

const port = process.env.PORT || 3000;
const DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const CLIENT_SECRET = process.env.AUTH0_CLIENT_SECRET;
const AUDIENCE = process.env.AUTH0_AUDIENCE;
const REDIRECT_URI = process.env.REDIRECT_URI || 'http://localhost:3000';
const REFRESH_BEFORE_SECONDS = Number(process.env.REFRESH_BEFORE_SECONDS || 300);

for (const [name, value] of Object.entries({ DOMAIN, CLIENT_ID, CLIENT_SECRET, AUDIENCE })) {
    if (!value) {
        console.error(`Не задано AUTH0_${name}: скопіюйте .env.example у .env і заповніть`);
        process.exit(1);
    }
}

const app = express();
app.use(express.json());

function parseCookies(header) {
    const cookies = {};
    for (const part of (header || '').split(';')) {
        const index = part.indexOf('=');
        if (index > 0) {
            cookies[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
        }
    }
    return cookies;
}

function decodeJwt(token) {
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
}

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

function tokenResponse(tokens, previousRefreshToken) {
    return {
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token || previousRefreshToken,
        expires_in: tokens.expires_in,
        expires_at: decodeJwt(tokens.access_token).exp,
    };
}

function authorizeUrl(state, challenge) {
    const params = new URLSearchParams({
        client_id: CLIENT_ID,
        redirect_uri: REDIRECT_URI,
        response_type: 'code',
        response_mode: 'query',
        scope: 'openid profile email offline_access',
        audience: AUDIENCE,
        state,
        code_challenge: challenge,
        code_challenge_method: 'S256',
    });
    return `https://${DOMAIN}/authorize?${params}`;
}

async function userInfo(accessToken) {
    const response = await fetch(`https://${DOMAIN}/userinfo`, {
        headers: { Authorization: `Bearer ${accessToken}` },
    });
    return { status: response.status, data: response.ok ? await response.json() : null };
}

function callbackPage(session) {
    const json = JSON.stringify(session).replace(/</g, '\\u003c');
    return `<!DOCTYPE html><html lang="uk"><head><meta charset="UTF-8"><title>Вхід виконано</title></head>
<body><p>Вхід виконано, перенаправляю…</p>
<script>
sessionStorage.setItem('session', JSON.stringify(${json}));
location.replace('/');
</script></body></html>`;
}

function errorPage(title, details) {
    return `<!DOCTYPE html><html lang="uk"><head><meta charset="UTF-8"><title>Помилка входу</title></head>
<body style="font-family:Arial,sans-serif;padding:40px"><h2>${title}</h2><pre>${details}</pre>
<p><a href="/">Спробувати ще раз</a></p></body></html>`;
}

app.get('/login', (req, res) => {
    const state = crypto.randomBytes(16).toString('hex');
    const verifier = crypto.randomBytes(32).toString('base64url');
    const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
    const cookieOptions = 'HttpOnly; SameSite=Lax; Path=/; Max-Age=1800';
    res.setHeader('Set-Cookie', [`oauth_state=${state}; ${cookieOptions}`, `oauth_verifier=${verifier}; ${cookieOptions}`]);
    const url = authorizeUrl(state, challenge);
    console.log('Перенаправлення на Auth0:', url.replace(/code_challenge=[^&]+/, 'code_challenge=…'));
    res.redirect(url);
});

async function handleCallback(req, res) {
    const { code, state, error, error_description: description } = req.query;
    const cookies = parseCookies(req.get('Cookie'));
    res.setHeader('Set-Cookie', ['oauth_state=; Max-Age=0; Path=/', 'oauth_verifier=; Max-Age=0; Path=/']);

    if (error) {
        console.log('Auth0 повернув помилку:', error, description);
        return res.status(400).send(errorPage(`Auth0: ${error}`, description || ''));
    }
    if (!state || state !== cookies.oauth_state) {
        console.log('Невірний state у відповіді: у URL', state, '| у cookie', cookies.oauth_state, '| cookie:', Object.keys(cookies).join(',') || 'немає');
        return res.status(400).send(errorPage('Невірний параметр state', 'Можлива спроба підробки запиту (CSRF)'));
    }

    console.log('Отримано authorization code, обмінюю його на токени');
    const { status, data } = await auth0Post('/oauth/token', {
        grant_type: 'authorization_code',
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        code,
        redirect_uri: REDIRECT_URI,
        code_verifier: cookies.oauth_verifier || '',
    });
    if (status !== 200) {
        console.log('Обмін коду не вдався:', data.error, data.error_description);
        return res.status(400).send(errorPage(`Auth0: ${data.error}`, data.error_description || ''));
    }

    console.log('Auth0 видав токени за code grant');
    res.send(callbackPage(tokenResponse(data)));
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

app.get('/', async (req, res, next) => {
    try {
        if (req.query.code || req.query.error) {
            return await handleCallback(req, res);
        }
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
    } catch (e) {
        next(e);
    }
});

app.get('/logout', (req, res) => {
    res.redirect('/');
});

app.get('/api/config', (req, res) => {
    res.json({ refreshBeforeSeconds: REFRESH_BEFORE_SECONDS });
});

app.post('/api/refresh', async (req, res) => {
    const { refresh_token: refreshToken } = req.body;
    if (!refreshToken) {
        return res.status(400).json({ error: 'refresh_token_required' });
    }

    const { status, data } = await auth0Post('/oauth/token', {
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
    });
    if (status !== 200) {
        console.log('Оновлення токена не вдалося:', data.error, data.error_description);
        return res.status(401).json({ error: data.error, message: data.error_description });
    }

    console.log('Токен оновлено через refresh_token');
    res.json(tokenResponse(data, refreshToken));
});

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`);
});
