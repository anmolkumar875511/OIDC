import cookieParser from 'cookie-parser';
import cors from 'cors';
import type { Express } from 'express';
import express from 'express';
import helmet from 'helmet';
import fs from 'node:fs/promises';
import { pinoHttp } from 'pino-http';
import { env } from './config/env.js';
import { pool } from './db/index.js';
import { logger } from './lib/logger.js';
import { errorHandler, notFound } from './middlewares/error.js';
import { authRouter } from './module/auth/auth.routes.js';

function createApplication(): Express {
    const app = express();
    app.set('trust proxy', env.TRUST_PROXY);
    app.use(helmet());
    app.use(
        cors({ origin: new URL(env.CLIENT_URL).origin, credentials: true })
    );
    app.use(pinoHttp({ logger }));
    app.use(express.json({ limit: '10kb' }));
    app.use(cookieParser());

    app.get('/', async (_req, res) => {
        res.json({ message: 'running' });
    });

    app.get('/health', async (_req, res) => {
        try {
            await pool.query('select 1');
            res.json({ status: 'ok' });
        } catch (err) {
            logger.error({ err }, 'Database health check failed');
            res.status(503).json({ status: 'unavailable' });
        }
    });

    app.get('/.well-known/openid-configuration', (_req, res) => {
        res.json({
            issuer: env.OIDC_ISSUER,
            jwks_uri: `${env.OIDC_ISSUER}/.well-known/jwks.json`,
            userinfo_endpoint: `${env.OIDC_ISSUER}/api/v1/auth/me`,
            id_token_signing_alg_values_supported: ['RS256'],
            subject_types_supported: ['public'],
            token_endpoint_auth_methods_supported: [
                'none',
                'client_secret_basic',
                'client_secret_post',
            ],
            response_types_supported: ['code'],
            grant_types_supported: ['authorization_code', 'refresh_token'],
            scopes_supported: ['openid', 'profile', 'email'],
        });
    });

    app.get('/.well-known/jwks.json', async (_req, res) => {
        const jwks = await fs.readFile(env.OIDC_JWKS_PATH, 'utf8');

        res.set('Cache-Control', 'public, max-age=300')
            .type('application/json')
            .send(jwks);
    });

    app.use('/api/v1/auth', authRouter);

    app.use(notFound);
    app.use(errorHandler);
    return app;
}

export { createApplication };
