import cors from 'cors';
import express, { Router, type ErrorRequestHandler } from 'express';
import { env } from '../../config/env.js';
import { db } from '../../db/index.js';
import { verifyAccessToken } from '../../lib/crypto.js';
import { limiter } from '../../middlewares/rateLimit.js';
import * as service from './oauth.service.js';

function discovery() {
    const base = env.OIDC_ISSUER;
    const authMethods = ['none', 'client_secret_basic', 'client_secret_post'];
    return {
        issuer: base,
        authorization_endpoint: `${base}/oauth/authorize`,
        token_endpoint: `${base}/oauth/token`,
        userinfo_endpoint: `${base}/oauth/userinfo`,
        revocation_endpoint: `${base}/oauth/revoke`,
        end_session_endpoint: `${base}/oauth/logout`,
        jwks_uri: `${base}/.well-known/jwks.json`,
        response_types_supported: ['code'],
        response_modes_supported: ['query'],
        grant_types_supported: ['authorization_code', 'refresh_token'],
        code_challenge_methods_supported: ['S256'],
        scopes_supported: service.SCOPES,
        subject_types_supported: ['public'],
        id_token_signing_alg_values_supported: ['RS256'],
        token_endpoint_auth_methods_supported: authMethods,
        revocation_endpoint_auth_methods_supported: authMethods,
        authorization_response_iss_parameter_supported: true,
        prompt_values_supported: ['none', 'login'],
        backchannel_logout_supported: true,
        backchannel_logout_session_supported: true,
    };
}

const clientCors = cors({
    origin: (origin, done) => {
        if (!origin) return done(null, false);
        db.query.clients.findMany().then(
            (all) =>
                done(
                    null,
                    all.some((c) =>
                        c.redirectUris.some(
                            (uri) => new URL(uri).origin === origin
                        )
                    )
                ),
            done
        );
    },
});

const toClientApp = (path: string, url: string) => {
    const target = new URL(path, env.CLIENT_URL);
    target.search = new URL(url, env.OIDC_ISSUER).search;
    return target.href;
};

const oauthRouter = Router();
oauthRouter.use(express.urlencoded({ extended: false, limit: '10kb' }));
oauthRouter.use((_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    next();
});

oauthRouter.get('/authorize', async (req, res) => {
    const params = service.authorizeSchema.parse(req.query);
    await service.checkClient(params);
    const target = new URL(toClientApp('/authorize', req.originalUrl));
    target.searchParams.delete('reauth');
    if (params.prompt === 'login' || params.max_age === 0) {
        target.searchParams.set('reauth', await service.createStamp(params));
    }
    res.redirect(target.href);
});

oauthRouter.get('/logout', (req, res) => {
    res.redirect(toClientApp('/logout', req.originalUrl));
});

oauthRouter.post('/token', limiter(100), async (req, res) => {
    const body = req.body ?? {};
    const client = await service.authenticateClient(
        req.headers.authorization,
        body
    );
    if (body.grant_type === 'authorization_code') {
        res.json(await service.exchangeCode(client.id, body));
    } else if (body.grant_type === 'refresh_token') {
        res.json(await service.refreshGrant(client.id, body.refresh_token));
    } else {
        throw new service.OAuthError(
            'unsupported_grant_type',
            'Unsupported grant type'
        );
    }
});

oauthRouter.post('/revoke', limiter(100), async (req, res) => {
    const client = await service.authenticateClient(
        req.headers.authorization,
        req.body ?? {}
    );
    await service.revoke(client.id, req.body?.token);
    res.status(200).end();
});

oauthRouter
    .route('/userinfo')
    .all(limiter(300))
    .get(async (req, res) => {
        res.json(await service.userInfo(req.headers.authorization));
    })
    .post(async (req, res) => {
        res.json(await service.userInfo(req.headers.authorization));
    });

const oauthErrors: ErrorRequestHandler = (err, _req, res, next) => {
    if (!(err instanceof service.OAuthError)) return next(err);
    if (err.status === 401) {
        res.set(
            'WWW-Authenticate',
            err.code === 'invalid_client'
                ? 'Basic realm="oauth"'
                : `Bearer error="${err.code}"`
        );
    }
    res.status(err.status).json({
        error: err.code,
        error_description: err.message,
    });
};
oauthRouter.use(oauthErrors);

const oauthApiRouter = Router();

oauthApiRouter.post('/authorize', limiter(60), async (req, res) => {
    const [scheme, token] = req.headers.authorization?.split(' ') ?? [];
    const claims =
        scheme === 'Bearer' && token
            ? await verifyAccessToken(token).catch(() => null)
            : null;
    res.set('Cache-Control', 'no-store').json(
        await service.authorize(
            service.authorizeSchema.parse(req.body),
            claims && { userId: claims.sub, sid: claims.sid },
            typeof req.body?.reauth === 'string' ? req.body.reauth : undefined
        )
    );
});

oauthApiRouter.post('/logout-target', limiter(60), async (req, res) => {
    const { client_id, post_logout_redirect_uri: uri, state } = req.body ?? {};
    const client =
        typeof client_id === 'string'
            ? await service.findClient(client_id)
            : undefined;
    let redirectTo: string | null = null;
    if (typeof uri === 'string' && client?.postLogoutUris.includes(uri)) {
        const url = new URL(uri);
        if (typeof state === 'string') url.searchParams.set('state', state);
        redirectTo = url.href;
    }
    res.json({ redirectTo });
});
oauthApiRouter.use(oauthErrors);

export { oauthRouter, oauthApiRouter, discovery, clientCors };
