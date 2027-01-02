import cookieParser from 'cookie-parser';
import cors from 'cors';
import type { Express } from 'express';
import express from 'express';
import helmet from 'helmet';
import { pinoHttp } from 'pino-http';
import { env } from './config/env.js';
import { pool } from './db/index.js';
import { logger } from './lib/logger.js';
import { errorHandler, notFound } from './middlewares/error.js';
import { publicJwks } from './lib/oidc.js';
import { accountRouter } from './module/account/account.routes.js';
import { adminRouter } from './module/admin/admin.routes.js';
import { authRouter } from './module/auth/auth.routes.js';
import {
    clientCors,
    discovery,
    oauthApiRouter,
    oauthRouter,
} from './module/oauth/oauth.routes.js';

function createApplication(): Express {
    const app = express();
    app.set('trust proxy', env.TRUST_PROXY);
    app.use(helmet());
    app.use(
        '/api',
        cors({ origin: new URL(env.CLIENT_URL).origin, credentials: true })
    );
    app.use('/.well-known', cors());
    app.use('/oauth', clientCors);
    app.use(pinoHttp({ logger }));
    app.use(express.json({ limit: '10kb' }));
    app.use(cookieParser());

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
        res.json(discovery());
    });

    app.get('/.well-known/jwks.json', async (_req, res) => {
        res.set('Cache-Control', 'public, max-age=300').json(
            await publicJwks()
        );
    });

    app.use('/api/v1/auth', authRouter);
    app.use('/api/v1/account', accountRouter);
    app.use('/api/v1/admin', adminRouter);
    app.use('/api/v1/oauth', oauthApiRouter);
    app.use('/oauth', oauthRouter);

    app.use(notFound);
    app.use(errorHandler);
    return app;
}

export { createApplication };
