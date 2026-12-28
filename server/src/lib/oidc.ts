import { importPKCS8, importSPKI, jwtVerify, SignJWT } from 'jose';
import fs from 'node:fs/promises';
import { env } from '../config/env.js';

let privateKeyPromise: ReturnType<typeof importPKCS8> | undefined;
let publicKeyPromise: ReturnType<typeof importSPKI> | undefined;

function getPrivateKey() {
    privateKeyPromise ??= fs
        .readFile(env.OIDC_PRIVATE_KEY_PATH, 'utf8')
        .then((pem) => importPKCS8(pem, 'RS256'));
    return privateKeyPromise;
}

function getPublicKey() {
    publicKeyPromise ??= fs
        .readFile(env.OIDC_PUBLIC_KEY_PATH, 'utf8')
        .then((pem) => importSPKI(pem, 'RS256'));
    return publicKeyPromise;
}

async function signAccessToken(userId: string) {
    const privateKey = await getPrivateKey();
    const jwks = JSON.parse(await fs.readFile(env.OIDC_JWKS_PATH, 'utf8'));
    const kid = jwks.keys[0].kid;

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
    const publicKey = await getPublicKey();

    const { payload } = await jwtVerify(token, publicKey, {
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
