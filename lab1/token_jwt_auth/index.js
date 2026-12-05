const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const path = require('path');

const port = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || crypto.randomBytes(32).toString('hex');
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';
const AUTH_HEADER = 'Authorization';

if (!process.env.JWT_SECRET) {
    console.warn('JWT_SECRET не задано: згенеровано випадковий ключ, токени стануть недійсними після перезапуску');
}

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const users = [
    {
        login: 'Login',
        password: 'Password',
        username: 'Username',
    },
    {
        login: 'Login1',
        password: 'Password1',
        username: 'Username1',
    }
];

function issueToken(user) {
    return jwt.sign(
        { username: user.username },
        JWT_SECRET,
        { algorithm: 'HS256', subject: user.login, expiresIn: JWT_EXPIRES_IN }
    );
}

app.use((req, res, next) => {
    const header = req.get(AUTH_HEADER);
    if (!header) {
        return next();
    }

    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) {
        return res.status(401).json({ error: 'Очікується заголовок Authorization: Bearer <token>' });
    }

    try {
        req.user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
        console.log('JWT payload', req.user);
        next();
    } catch (e) {
        console.log('JWT rejected:', e.message);
        res.status(401).json({ error: e.message });
    }
});

app.get('/', (req, res) => {
    if (req.user) {
        return res.json({
            username: req.user.username,
            login: req.user.sub,
            expiresAt: new Date(req.user.exp * 1000).toISOString(),
            logout: `http://localhost:${port}/logout`
        });
    }
    res.sendFile(path.join(__dirname, 'index.html'));
});

app.get('/logout', (req, res) => {
    res.redirect('/');
});

app.post('/api/login', (req, res) => {
    const { login, password } = req.body;

    const user = users.find((user) => user.login == login && user.password == password);

    if (!user) {
        return res.status(401).send();
    }

    const token = issueToken(user);
    console.log('Issued JWT for', user.login, token);
    res.json({ token });
});

app.listen(port, () => {
    console.log(`Example app listening on port ${port}`);
});
