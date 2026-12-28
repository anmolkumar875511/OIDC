import { createLocalJWKSet, importPKCS8, jwtVerify, SignJWT } from 'jose';
import fs from 'node:fs/promises';
import { env } from '../config/env.js';

let privateKeyPromise: ReturnType<typeof importPKCS8> | undefined;
let jwksPromise: Promise<ReturnType<typeof createLocalJWKSet>> | undefined;

async function getPrivateKey() {
    privateKeyPromise ??= fs
        .readFile(env.OIDC_PRIVATE_KEY_PATH, 'utf8')
        .then((pem) => importPKCS8(pem, 'RS256'));

    return privateKeyPromise;
}

async function getJWKS() {
    jwksPromise ??= fs
        .readFile(env.OIDC_JWKS_PATH, 'utf8')
        .then((content) => JSON.parse(content))
        .then((jwks) => createLocalJWKSet(jwks));

    return jwksPromise;
}

async function signAccessToken(userId: string) {
    const privateKey = await getPrivateKey();

    const jwks = JSON.parse(await fs.readFile(env.OIDC_JWKS_PATH, 'utf8'));

    const kid = jwks.keys.find(
        (key: { use?: string; alg?: string }) =>
            key.use === 'sig' && key.alg === 'RS256'
    )?.kid;

    if (!kid) {
        throw new Error('No signing key found in JWKS');
    }

    return new SignJWT()
        .setProtectedHeader({
            alg: 'RS256',
            typ: 'JWT',
            kid,
        })
        .setSubject(userId)
        .setIssuer(env.OIDC_ISSUER)
        .setAudience(env.OIDC_AUDIENCE)
        .setIssuedAt()
        .setExpirationTime(`${env.ACCESS_TOKEN_TTL_MINUTES}m`)
        .sign(privateKey);
}

async function verifyAccessToken(token: string) {
    const jwks = await getJWKS();

    const { payload } = await jwtVerify(token, jwks, {
        algorithms: ['RS256'],
        issuer: env.OIDC_ISSUER,
        audience: env.OIDC_AUDIENCE,
        requiredClaims: ['sub', 'exp', 'iat'],
    });

    if (typeof payload.sub !== 'string') {
        throw new Error('Invalid token subject');
    }

    return payload.sub;
}

export { signAccessToken, verifyAccessToken };
