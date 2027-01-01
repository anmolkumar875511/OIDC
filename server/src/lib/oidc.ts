import {
    SignJWT,
    importJWK,
    jwtVerify,
    createLocalJWKSet,
    type JWK,
} from 'jose';
import fs from 'node:fs/promises';
import { env } from '../config/env.js';

async function readKeys(): Promise<JWK[]> {
    return JSON.parse(await fs.readFile(env.OIDC_KEYS_PATH, 'utf8')).keys;
}

async function publicJwks() {
    const keys = await readKeys();
    return {
        keys: keys.map(({ kty, n, e, kid, use, alg }) => ({
            kty: kty!,
            n: n!,
            e: e!,
            kid: kid!,
            use: use!,
            alg: alg!,
        })),
    };
}

async function signJwt(
    claims: Record<string, unknown>,
    options: {
        sub: string;
        aud: string;
        typ: 'JWT' | 'at+jwt' | 'logout+jwt';
    }
) {
    const [key] = await readKeys();
    if (!key?.kid) throw new Error('No signing key: run npm run keys:rotate');

    return new SignJWT(claims)
        .setProtectedHeader({ alg: 'RS256', typ: options.typ, kid: key.kid })
        .setSubject(options.sub)
        .setIssuer(env.OIDC_ISSUER)
        .setAudience(options.aud)
        .setIssuedAt()
        .setExpirationTime(`${env.ACCESS_TOKEN_TTL_MINUTES}m`)
        .sign(await importJWK(key, 'RS256'));
}

const signAccessToken = (userId: string, sid: string) =>
    signJwt({ sid }, { sub: userId, aud: env.OIDC_AUDIENCE, typ: 'JWT' });

async function verifyJwt(
    token: string,
    options: { typ: 'JWT' | 'at+jwt'; audience?: string }
) {
    const { payload } = await jwtVerify(
        token,
        createLocalJWKSet(await publicJwks()),
        {
            ...options,
            algorithms: ['RS256'],
            issuer: env.OIDC_ISSUER,
            requiredClaims: ['sub', 'sid', 'exp', 'iat'],
        }
    );
    return payload as typeof payload & { sub: string; sid: string };
}

const verifyAccessToken = (token: string) =>
    verifyJwt(token, { typ: 'JWT', audience: env.OIDC_AUDIENCE });

export { publicJwks, signJwt, verifyJwt, signAccessToken, verifyAccessToken };
