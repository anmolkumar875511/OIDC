import { desc, eq } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { db } from '../../db/index.js';
import { clients } from '../../db/schema.js';
import { randomToken, sha256 } from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';
import { logger } from '../../lib/logger.js';
import { requireAuth } from '../../middlewares/auth.js';
import { limiter } from '../../middlewares/rateLimit.js';
import { parseBody } from '../../middlewares/validate.js';

const uri = z
    .url()
    .max(2000)
    .refine((value) => {
        const url = new URL(value);
        const local = ['localhost', '127.0.0.1'].includes(url.hostname);
        return (
            !value.includes('#') &&
            (url.protocol === 'https:' || (local && url.protocol === 'http:'))
        );
    }, 'Use https (http only for localhost), without #');

const clientSchema = z.strictObject({
    name: z.string().trim().min(1).max(100),
    public: z.boolean(),
    redirectUris: z.array(uri).min(1).max(10),
    postLogoutUris: z.array(uri).max(10),
    backchannelLogoutUri: uri.optional(),
});

const adminRouter = Router();
adminRouter.use(limiter(100), requireAuth, (_req, res, next) => {
    const { role, totpEnabledAt } = res.locals.user;
    if (role !== 'admin' || !totpEnabledAt) {
        throw new AppError(403, 'Admin with MFA required', 'FORBIDDEN');
    }
    res.set('Cache-Control', 'no-store');
    next();
});

adminRouter.get('/clients', async (_req, res) => {
    const all = await db.query.clients.findMany({
        orderBy: desc(clients.createdAt),
    });
    res.json(
        all.map(({ secretHash, ...client }) => ({
            ...client,
            public: !secretHash,
        }))
    );
});

adminRouter.post('/clients', async (req, res) => {
    const { public: isPublic, ...body } = parseBody(clientSchema, req);
    const secret = isPublic ? null : randomToken();
    const id = randomUUID();
    await db.insert(clients).values({
        ...body,
        id,
        backchannelLogoutUri: body.backchannelLogoutUri ?? null,
        secretHash: secret && sha256(secret),
    });
    logger.info({ admin: res.locals.id, client: id }, 'Client created');
    res.status(201).json({ clientId: id, clientSecret: secret });
});

adminRouter.delete('/clients/:id', async (req, res) => {
    await db.delete(clients).where(eq(clients.id, String(req.params.id)));
    logger.info(
        { admin: res.locals.id, client: req.params.id },
        'Client deleted'
    );
    res.status(204).end();
});

export { adminRouter };
