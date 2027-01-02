import { eq } from 'drizzle-orm';
import type { RequestHandler } from 'express';
import { db } from '../db/index.js';
import { users } from '../db/schema.js';
import { AppError } from '../lib/error.js';
import { verifyAccessToken } from '../lib/oidc.js';
import { sessionInfo } from '../lib/sessions.js';

export const requireAuth: RequestHandler = async (req, res, next) => {
    const unauthorized = new AppError(
        401,
        'Authentication required',
        'UNAUTHORIZED'
    );
    const [scheme, token] = req.headers.authorization?.split(' ') ?? [];
    if (scheme !== 'Bearer' || !token) throw unauthorized;
    const claims = await verifyAccessToken(token).catch(() => null);
    if (!claims || !(await sessionInfo(claims.sid, claims.sub))) {
        throw unauthorized;
    }
    const user = await db.query.users.findFirst({
        where: eq(users.id, claims.sub),
    });
    if (!user) throw unauthorized;
    res.locals.id = user.id;
    res.locals.user = user;
    next();
};
