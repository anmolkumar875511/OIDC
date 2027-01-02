import { and, eq, gt, isNull } from 'drizzle-orm';
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { jwtVerify, SignJWT } from 'jose';
import { z } from 'zod';
import { env } from '../../config/env.js';
import { db } from '../../db/index.js';
import {
    authCodes,
    clients,
    clientSessions,
    refreshTokens,
    users,
} from '../../db/schema.js';
import { sessionInfo } from '../../lib/sessions.js';
import { randomToken, sha256 } from '../../lib/crypto.js';
import { signJwt, verifyJwt } from '../../lib/oidc.js';

const SCOPES = ['openid', 'profile', 'email', 'offline_access'];

class OAuthError extends Error {
    constructor(
        readonly code: string,
        message: string,
        readonly status = 400
    ) {
        super(message);
    }
}

const authorizeSchema = z.object({
    client_id: z.string().max(100),
    redirect_uri: z.string().max(2000),
    response_type: z.string().optional(),
    scope: z.string().max(200).optional(),
    state: z.string().max(500).optional(),
    nonce: z.string().max(500).optional(),
    code_challenge: z.string().optional(),
    code_challenge_method: z.string().optional(),
    prompt: z.string().optional(),
    max_age: z.coerce.number().int().min(0).optional(),
});
type AuthorizeParams = z.infer<typeof authorizeSchema>;

const stampKey = new TextEncoder().encode(env.JWT_ACCESS_SECRET);

const createStamp = (params: AuthorizeParams) =>
    new SignJWT({
        client_id: params.client_id,
        state: params.state ?? '',
        at: Date.now(), // iat is only second precision
    })
        .setProtectedHeader({ alg: 'HS256', typ: 'reauth+jwt' })
        .setIssuedAt()
        .setExpirationTime('10m')
        .sign(stampKey);

async function readStamp(params: AuthorizeParams, stamp?: string) {
    if (!stamp) return null;
    try {
        const { payload } = await jwtVerify(stamp, stampKey, {
            algorithms: ['HS256'],
            typ: 'reauth+jwt',
        });
        return payload.client_id === params.client_id &&
            payload.state === (params.state ?? '')
            ? Number(payload.at)
            : null;
    } catch {
        throw new OAuthError(
            'invalid_request',
            'Login request expired, start again from the app'
        );
    }
}

const findClient = (id: string) =>
    db.query.clients.findFirst({ where: eq(clients.id, id) });

export async function checkClient(params: AuthorizeParams) {
    const client = await findClient(params.client_id);
    if (!client?.redirectUris.includes(params.redirect_uri)) {
        throw new OAuthError(
            'invalid_request',
            'Unknown client or redirect URI'
        );
    }
    return client;
}

export async function authorize(
    params: AuthorizeParams,
    login: { userId: string; sid: string } | null,
    reauth?: string
) {
    const client = await checkClient(params);
    const redirect = (values: Record<string, string>) => {
        const url = new URL(params.redirect_uri);
        for (const [key, value] of Object.entries(values)) {
            url.searchParams.set(key, value);
        }
        if (params.state !== undefined) {
            url.searchParams.set('state', params.state);
        }
        url.searchParams.set('iss', env.OIDC_ISSUER);
        return { redirectTo: url.href };
    };
    const fail = (error: string, error_description: string) =>
        redirect({ error, error_description });

    if (params.response_type !== 'code') {
        return fail('unsupported_response_type', 'Only code is supported');
    }
    const scopes = (params.scope ?? '').split(' ').filter(Boolean);
    if (!scopes.includes('openid')) {
        return fail('invalid_scope', 'The openid scope is required');
    }
    if (
        params.code_challenge_method !== 'S256' ||
        !/^[\w-]{43}$/.test(params.code_challenge ?? '')
    ) {
        return fail('invalid_request', 'PKCE with S256 is required');
    }
    if (params.prompt && !['none', 'login'].includes(params.prompt)) {
        return fail('invalid_request', 'Unsupported prompt');
    }

    const session = login && (await sessionInfo(login.sid, login.userId));
    const forced = params.prompt === 'login' || params.max_age === 0;
    const stampedAt = forced ? await readStamp(params, reauth) : null;
    const stale =
        session &&
        (forced
            ? !stampedAt || session.authTime.getTime() < stampedAt
            : params.max_age !== undefined &&
              Date.now() - session.authTime.getTime() > params.max_age * 1000);
    if (!session || stale) {
        return params.prompt === 'none'
            ? fail('login_required', 'User must log in')
            : { loginRequired: true, reauthenticate: Boolean(stale) };
    }

    const code = randomToken();
    await db.insert(authCodes).values({
        codeHash: sha256(code),
        grantId: randomUUID(),
        clientId: client.id,
        userId: login.userId,
        sid: login.sid,
        scope: SCOPES.filter((s) => scopes.includes(s)).join(' '),
        authTime: session.authTime,
        expiresAt: new Date(Date.now() + 60_000),
        redirectUri: params.redirect_uri,
        codeChallenge: params.code_challenge!,
        nonce: params.nonce ?? null,
    });
    return redirect({ code });
}

export async function authenticateClient(
    header: string | undefined,
    body: Record<string, unknown>
) {
    const invalid = new OAuthError(
        'invalid_client',
        'Client authentication failed',
        401
    );
    let id = body.client_id;
    let secret = body.client_secret;
    if (header?.startsWith('Basic ')) {
        const decoded = Buffer.from(header.slice(6), 'base64').toString();
        const colon = decoded.indexOf(':');
        if (colon < 0) throw invalid;
        id = decoded.slice(0, colon);
        secret = decoded.slice(colon + 1);
    }
    if (typeof id !== 'string') throw invalid;
    const client = await findClient(id);
    if (!client) throw invalid;
    if (client.secretHash) {
        if (
            typeof secret !== 'string' ||
            !timingSafeEqual(
                Buffer.from(sha256(secret)),
                Buffer.from(client.secretHash)
            )
        ) {
            throw invalid;
        }
    }
    return client;
}

type Grant = Omit<typeof refreshTokens.$inferSelect, 'tokenHash' | 'revokedAt'>;

const invalidGrant = () =>
    new OAuthError('invalid_grant', 'Grant is invalid or expired');

const revokeGrant = (grantId: string) =>
    db
        .update(refreshTokens)
        .set({ revokedAt: new Date() })
        .where(eq(refreshTokens.grantId, grantId));

async function userClaims(userId: string, scope: string) {
    const user = await db.query.users.findFirst({
        where: eq(users.id, userId),
    });
    if (!user) throw invalidGrant();
    const scopes = scope.split(' ');
    return {
        ...(scopes.includes('profile') && {
            name: [user.firstName, user.lastName].filter(Boolean).join(' '),
            given_name: user.firstName,
            ...(user.lastName && { family_name: user.lastName }),
        }),
        ...(scopes.includes('email') && {
            email: user.email,
            email_verified: user.emailVerifiedAt !== null,
        }),
    };
}

async function issueTokens(grant: Grant, nonce?: string | null) {
    const { userId, clientId, scope, sid } = grant;
    await db
        .insert(clientSessions)
        .values({ sid, clientId, userId })
        .onConflictDoNothing();
    const accessToken = await signJwt(
        { sid, scope, client_id: clientId, jti: randomUUID() },
        { sub: userId, aud: clientId, typ: 'at+jwt' }
    );
    const idToken = await signJwt(
        {
            ...(await userClaims(userId, scope)),
            sid,
            auth_time: Math.floor(grant.authTime.getTime() / 1000),
            ...(nonce && { nonce }),
        },
        { sub: userId, aud: clientId, typ: 'JWT' }
    );

    let refreshToken: string | undefined;
    if (scope.split(' ').includes('offline_access')) {
        refreshToken = randomToken();
        await db.insert(refreshTokens).values({
            tokenHash: sha256(refreshToken),
            grantId: grant.grantId,
            clientId,
            userId,
            sid,
            scope,
            authTime: grant.authTime,
            expiresAt: grant.expiresAt,
        });
    }
    return {
        token_type: 'Bearer',
        access_token: accessToken,
        id_token: idToken,
        expires_in: env.ACCESS_TOKEN_TTL_MINUTES * 60,
        scope,
        ...(refreshToken && { refresh_token: refreshToken }),
    };
}

async function exchangeCode(
    clientId: string,
    { code, redirect_uri, code_verifier }: Record<string, unknown>
) {
    if (
        typeof code !== 'string' ||
        typeof code_verifier !== 'string' ||
        !/^[\w.~-]{43,128}$/.test(code_verifier)
    ) {
        throw new OAuthError('invalid_request', 'code and verifier required');
    }
    const match = and(
        eq(authCodes.codeHash, sha256(code)),
        eq(authCodes.clientId, clientId)
    );
    const [row] = await db
        .update(authCodes)
        .set({ usedAt: new Date() })
        .where(and(match, isNull(authCodes.usedAt)))
        .returning();
    if (!row) {
        const used = await db.query.authCodes.findFirst({ where: match });
        if (used) await revokeGrant(used.grantId);
        throw invalidGrant();
    }
    const challenge = createHash('sha256')
        .update(code_verifier)
        .digest('base64url');
    const session = await sessionInfo(row.sid, row.userId);
    if (
        !session ||
        row.expiresAt <= new Date() ||
        row.redirectUri !== redirect_uri ||
        row.codeChallenge !== challenge
    ) {
        throw invalidGrant();
    }
    return issueTokens({ ...row, expiresAt: session.expiresAt }, row.nonce);
}

async function refreshGrant(clientId: string, token: unknown) {
    if (typeof token !== 'string') throw invalidGrant();
    const match = and(
        eq(refreshTokens.tokenHash, sha256(token)),
        eq(refreshTokens.clientId, clientId)
    );
    const [claimed] = await db
        .update(refreshTokens)
        .set({ revokedAt: new Date() })
        .where(
            and(
                match,
                isNull(refreshTokens.revokedAt),
                gt(refreshTokens.expiresAt, new Date())
            )
        )
        .returning();
    if (!claimed) {
        const old = await db.query.refreshTokens.findFirst({ where: match });
        if (old) await revokeGrant(old.grantId);
        throw invalidGrant();
    }
    if (!(await sessionInfo(claimed.sid, claimed.userId))) {
        throw invalidGrant();
    }
    return issueTokens(claimed);
}

async function revoke(clientId: string, token: unknown) {
    if (typeof token !== 'string') return;
    const row = await db.query.refreshTokens.findFirst({
        where: and(
            eq(refreshTokens.tokenHash, sha256(token)),
            eq(refreshTokens.clientId, clientId)
        ),
    });
    if (row) await revokeGrant(row.grantId);
}

async function userInfo(header: string | undefined) {
    const invalid = new OAuthError('invalid_token', 'Invalid token', 401);
    if (!header?.startsWith('Bearer ')) throw invalid;
    const claims = await verifyJwt(header.slice(7), { typ: 'at+jwt' }).catch(
        () => {
            throw invalid;
        }
    );
    if (!(await sessionInfo(claims.sid, claims.sub))) throw invalid;
    return {
        sub: claims.sub,
        ...(await userClaims(claims.sub, String(claims.scope))),
    };
}

export {
    SCOPES,
    OAuthError,
    authorizeSchema,
    createStamp,
    findClient,
    exchangeCode,
    refreshGrant,
    revoke,
    userInfo,
};
