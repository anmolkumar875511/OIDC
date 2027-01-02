import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { execSync } from 'node:child_process';
import { createServer } from 'node:http';
import { eq } from 'drizzle-orm';
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from 'jose';
import { totp } from '../src/lib/mfa.js';
import { env } from '../src/config/env.js';
import { db, pool } from '../src/db/index.js';
import { clients, users } from '../src/db/schema.js';
import { hashPassword, randomToken } from '../src/lib/crypto.js';

const base = env.OIDC_ISSUER;
const redirect_uri = 'http://localhost:4000/callback';
const client_id = randomUUID();
const email = `${client_id}@test.dev`;
const password = 'correct-horse-battery';
await db.insert(clients).values({
    id: client_id,
    name: 'test',
    redirectUris: [redirect_uri],
    postLogoutUris: [],
});
await db.insert(users).values({
    firstName: 'Test',
    email,
    passwordHash: await hashPassword(password),
    emailVerifiedAt: new Date(),
});

const json = (path: string, body: object, headers = {}) =>
    fetch(base + path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...headers },
        body: JSON.stringify(body),
    });
const logoutTokens: string[] = [];
const receiver = createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
        logoutTokens.push(new URLSearchParams(body).get('logout_token')!);
        res.end();
    });
}).listen(4001);
await db
    .update(clients)
    .set({ backchannelLogoutUri: 'http://localhost:4001/logout' })
    .where(eq(clients.id, client_id));

const login = await json('/api/v1/auth/login', { email, password });
let cookie = login.headers.getSetCookie()[0]!.split(';')[0]!;
const bearer = {
    Authorization: `Bearer ${((await login.json()) as any).accessToken}`,
};

const verifier = randomToken();
const params = {
    client_id,
    redirect_uri,
    response_type: 'code',
    state: 's1',
    nonce: 'n1',
    scope: 'openid email offline_access',
    code_challenge_method: 'S256',
    code_challenge: createHash('sha256').update(verifier).digest('base64url'),
};
const getCode = async () => {
    const res = (await (
        await json('/api/v1/oauth/authorize', params, bearer)
    ).json()) as any;
    return new URL(res.redirectTo).searchParams.get('code')!;
};
const token = async (body: Record<string, string>) => {
    const res = await fetch(`${base}/oauth/token`, {
        method: 'POST',
        body: new URLSearchParams({ client_id, ...body }),
    });
    return { status: res.status, body: (await res.json()) as any };
};
const exchange = (code: string, code_verifier = verifier) =>
    token({
        grant_type: 'authorization_code',
        code,
        redirect_uri,
        code_verifier,
    });
const refresh = (refresh_token: string) =>
    token({ grant_type: 'refresh_token', refresh_token });
const userinfo = (t: string) =>
    fetch(`${base}/oauth/userinfo`, {
        headers: { Authorization: `Bearer ${t}` },
    });

const badUri = await fetch(
    `${base}/oauth/authorize?${new URLSearchParams({ ...params, redirect_uri: 'https://evil.test' })}`,
    { redirect: 'manual' }
);
assert.equal(badUri.status, 400);

assert.equal((await exchange(await getCode(), randomToken())).status, 400);

const code = await getCode();
const first = await exchange(code);
assert.equal(first.status, 200);
const jwks = createLocalJWKSet(
    (await (await fetch(`${base}/.well-known/jwks.json`)).json()) as any
);
const { payload } = await jwtVerify(first.body.id_token, jwks, {
    issuer: base,
    audience: client_id,
});
assert.equal(payload.nonce, 'n1');
assert.equal(payload.email, email);
assert.equal((await userinfo(first.body.access_token)).status, 200);
assert.equal((await userinfo(first.body.id_token)).status, 401);
assert.equal(
    (
        await fetch(`${base}/api/v1/account`, {
            headers: { Authorization: `Bearer ${first.body.access_token}` },
        })
    ).status,
    401
);
assert.equal((await exchange(code)).status, 400);
assert.equal((await refresh(first.body.refresh_token)).status, 400);

const second = await exchange(await getCode());
const rotated = await refresh(second.body.refresh_token);
assert.equal(rotated.status, 200);
assert.equal((await refresh(second.body.refresh_token)).status, 400);
assert.equal((await refresh(rotated.body.refresh_token)).status, 400);

const ask = async (extra: object) =>
    (await (
        await json('/api/v1/oauth/authorize', { ...params, ...extra }, bearer)
    ).json()) as any;
assert.equal((await ask({ prompt: 'login' })).loginRequired, true);
const start = await fetch(
    `${base}/oauth/authorize?${new URLSearchParams({ ...params, prompt: 'login' })}`,
    { redirect: 'manual' }
);
const reauth = new URL(start.headers.get('location')!).searchParams.get(
    'reauth'
)!;
assert.equal((await ask({ prompt: 'login', reauth })).loginRequired, true);
await new Promise((done) => setTimeout(done, 1100));
const again = await json(
    '/api/v1/auth/login',
    { email, password },
    { Cookie: cookie }
);
cookie = again.headers.getSetCookie()[0]!.split(';')[0]!;
bearer.Authorization = `Bearer ${((await again.json()) as any).accessToken}`;
assert.ok(
    (await ask({ prompt: 'login', reauth })).redirectTo.includes('code=')
);

const before = await exchange(await getCode());
execSync('npm run keys:rotate');
assert.equal((await userinfo(before.body.access_token)).status, 200);
const after = await exchange(await getCode());
assert.notEqual(
    decodeProtectedHeader(after.body.id_token).kid,
    decodeProtectedHeader(before.body.id_token).kid
);
const published = (await (
    await fetch(`${base}/.well-known/jwks.json`)
).json()) as any;
assert.equal(published.keys.length, 2);
assert.ok(published.keys.every((k: any) => !k.d));

const admin = () => fetch(`${base}/api/v1/admin/clients`, { headers: bearer });
assert.equal((await admin()).status, 403);

const setup = (await (
    await json('/api/v1/account/mfa/setup', { password }, bearer)
).json()) as any;
const step = Math.floor(Date.now() / 30_000);
const enabled = await json(
    '/api/v1/account/mfa/enable',
    { code: totp(setup.secret, step) },
    bearer
);
const { backupCodes } = (await enabled.json()) as any;
const signIn = async (code?: string) =>
    (
        await json('/api/v1/auth/login', {
            email,
            password,
            ...(code && { code }),
        })
    ).status;
assert.equal(await signIn(), 401);
assert.equal(await signIn(totp(setup.secret, step)), 401); // replay
assert.equal(await signIn(totp(setup.secret, step + 1)), 200);
assert.equal(await signIn(backupCodes[0]), 200);
assert.equal(await signIn(backupCodes[0]), 401);
await db.update(users).set({ role: 'admin' }).where(eq(users.email, email));
assert.equal((await admin()).status, 200);

const third = await exchange(await getCode());
await fetch(`${base}/api/v1/auth/logout`, {
    method: 'POST',
    headers: { Cookie: cookie },
});
assert.equal((await refresh(third.body.refresh_token)).status, 400);
assert.equal((await userinfo(third.body.access_token)).status, 401);

await new Promise((done) => setTimeout(done, 500));
const logoutClaims = (
    await jwtVerify(
        logoutTokens.at(-1)!,
        createLocalJWKSet(
            (await (await fetch(`${base}/.well-known/jwks.json`)).json()) as any
        ),
        { issuer: base, audience: client_id, typ: 'logout+jwt' }
    )
).payload;
assert.ok(logoutClaims.sid && logoutClaims.events);
receiver.close();

console.log('All OIDC checks passed');
await pool.end();
