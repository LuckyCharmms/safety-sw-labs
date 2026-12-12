const crypto = require('crypto');
const express = require('express');
const jose = require('jose');
const path = require('path');

const port = process.env.PORT || 3000;
const DOMAIN = process.env.AUTH0_DOMAIN;
const CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const CLIENT_SECRET = process.env.AUTH0_CLIENT_SECRET;
const AUDIENCE = process.env.AUTH0_AUDIENCE;
const REALM = process.env.AUTH0_REALM || 'Username-Password-Authentication';
const REFRESH_BEFORE_SECONDS = Number(process.env.REFRESH_BEFORE_SECONDS || 300);
const ISSUER = `https://${DOMAIN}/`;
const PEM_URL = process.env.AUTH0_PEM_URL || `https://${DOMAIN}/pem`;
const ENCRYPT_TOKENS = (process.env.ENCRYPT_TOKENS || 'true') === 'true';

let encryptionKey;
if (process.env.TOKEN_ENCRYPTION_KEY) {
    encryptionKey = Buffer.from(process.env.TOKEN_ENCRYPTION_KEY, 'base64url');
} else {
    encryptionKey = crypto.randomBytes(32);
    console.warn('TOKEN_ENCRYPTION_KEY не задано: ключ шифрування випадковий, токени стануть недійсними після перезапуску');
}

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

let signingKeyCache = { key: null, info: null, loadedAt: 0 };

async function loadSigningKey(force = false) {
    const fresh = signingKeyCache.key && Date.now() - signingKeyCache.loadedAt < 3600 * 1000;
    if (fresh && !force) {
        return signingKeyCache.key;
    }

    const response = await fetch(PEM_URL);
    if (!response.ok) {
        throw new Error(`Не вдалося завантажити публічний ключ з ${PEM_URL}: ${response.status}`);
    }
    const pem = await response.text();
    const certificate = new crypto.X509Certificate(pem);
    signingKeyCache = {
        key: await jose.importX509(pem, 'RS256'),
        info: {
            source: PEM_URL,
            subject: certificate.subject,
            validTo: certificate.validTo,
            sha1Fingerprint: certificate.fingerprint,
        },
        loadedAt: Date.now(),
    };
    console.log('Завантажено публічний ключ', signingKeyCache.info.source, signingKeyCache.info.sha1Fingerprint);
    return signingKeyCache.key;
}

async function verifyAccessToken(jwt) {
    const options = { issuer: ISSUER, audience: AUDIENCE, algorithms: ['RS256'] };
    try {
        return await jose.jwtVerify(jwt, await loadSigningKey(), options);
    } catch (e) {
        if (e instanceof jose.errors.JWSSignatureVerificationFailed) {
            return jose.jwtVerify(jwt, await loadSigningKey(true), options);
        }
        throw e;
    }
}

async function wrapToken(jwt) {
    if (!ENCRYPT_TOKENS) {
        return jwt;
    }
    return new jose.CompactEncrypt(new TextEncoder().encode(jwt))
        .setProtectedHeader({ alg: 'dir', enc: 'A256GCM', cty: 'JWT' })
        .encrypt(encryptionKey);
}

async function unwrapToken(token) {
    if (!ENCRYPT_TOKENS) {
        return token;
    }
    const { plaintext, protectedHeader } = await jose.compactDecrypt(token, encryptionKey);
    if (protectedHeader.cty !== 'JWT') {
        throw new jose.errors.JWEInvalid('Усередині JWE очікується вкладений JWT');
    }
    return new TextDecoder().decode(plaintext);
}

function describeError(e) {
    if (e instanceof jose.errors.JWTExpired) {
        return { error: 'token_expired', message: 'Термін дії токена минув' };
    }
    if (e instanceof jose.errors.JWSSignatureVerificationFailed) {
        return { error: 'invalid_signature', message: 'Підпис JWT не збігається з публічним ключем Auth0' };
    }
    if (e instanceof jose.errors.JWTClaimValidationFailed) {
        return { error: 'invalid_claims', message: `Не пройшла перевірка поля ${e.claim}: ${e.reason}` };
    }
    if (e instanceof jose.errors.JWEDecryptionFailed || e instanceof jose.errors.JWEInvalid) {
        return { error: 'invalid_token', message: 'Не вдалося розшифрувати токен (JWE)' };
    }
    return { error: 'invalid_token', message: e.message };
}

async function tokenResponse(tokens, previousRefreshToken) {
    const { payload } = await verifyAccessToken(tokens.access_token);
    return {
        access_token: await wrapToken(tokens.access_token),
        token_format: ENCRYPT_TOKENS ? 'JWE' : 'JWT',
        refresh_token: tokens.refresh_token || previousRefreshToken,
        expires_in: tokens.expires_in,
        expires_at: payload.exp,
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

    let jwt;
    let verified;
    try {
        jwt = await unwrapToken(token);
        verified = await verifyAccessToken(jwt);
    } catch (e) {
        const problem = describeError(e);
        console.log('Токен відхилено:', problem.error, '-', problem.message);
        return res.status(401).json(problem);
    }

    const { payload, protectedHeader } = verified;
    console.log(`Підпис JWT перевірено: alg=${protectedHeader.alg}, kid=${protectedHeader.kid}, sub=${payload.sub}`);

    const info = await userInfo(jwt);
    req.user = info.data || { sub: payload.sub };
    req.tokenClaims = payload;
    req.tokenHeader = protectedHeader;
    req.tokenRemaining = payload.exp - Math.floor(Date.now() / 1000);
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
            signature: { verified: true, alg: req.tokenHeader.alg, kid: req.tokenHeader.kid },
            tokenFormat: ENCRYPT_TOKENS ? 'JWE' : 'JWT',
            logout: `http://localhost:${port}/logout`,
        });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => {
    res.redirect('/');
});

app.get('/api/key-info', async (req, res) => {
    await loadSigningKey();
    res.json({ ...signingKeyCache.info, issuer: ISSUER, audience: AUDIENCE, encryptTokens: ENCRYPT_TOKENS });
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
    res.json(await tokenResponse(data));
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
    res.json(await tokenResponse(data, refreshToken));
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
