import { eq } from 'drizzle-orm';
import { randomBytes } from 'node:crypto';
import { Router } from 'express';
import { z } from 'zod';
import { db } from '../../db/index.js';
import { users } from '../../db/schema.js';
import { sha256, verifyPassword } from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';
import {
    encrypt,
    matchStep,
    newSecret,
    useSecondFactor,
} from '../../lib/mfa.js';
import { requireAuth } from '../../middlewares/auth.js';
import { limiter } from '../../middlewares/rateLimit.js';
import { parseBody } from '../../middlewares/validate.js';

const password = z.string().min(1).max(132);
const code = z.string().trim().max(32);
const wrong = () => new AppError(400, 'Wrong password or code', 'WRONG_INPUT');

const accountRouter = Router();
accountRouter.use(limiter(100), requireAuth, (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
});

accountRouter.get('/', (_req, res) => {
    const { email, role, totpEnabledAt } = res.locals.user;
    res.json({ email, role, mfaEnabled: Boolean(totpEnabledAt) });
});

accountRouter.post('/mfa/setup', limiter(10), async (req, res) => {
    const body = parseBody(z.strictObject({ password }), req);
    const user = res.locals.user;
    if (
        user.totpEnabledAt ||
        !(await verifyPassword(user.passwordHash, body.password))
    ) {
        throw wrong();
    }
    const secret = newSecret();
    await db
        .update(users)
        .set({ totpSecret: encrypt(secret) })
        .where(eq(users.id, user.id));
    const label = encodeURIComponent(user.email);
    res.json({
        secret,
        uri: `otpauth://totp/${label}?secret=${secret}&issuer=SSO`,
    });
});

accountRouter.post('/mfa/enable', limiter(10), async (req, res) => {
    const body = parseBody(z.strictObject({ code }), req);
    const user = res.locals.user;
    const step =
        !user.totpEnabledAt && user.totpSecret
            ? matchStep(user.totpSecret, body.code)
            : undefined;
    if (!step) throw wrong();
    const backupCodes = Array.from({ length: 8 }, () =>
        randomBytes(8).toString('hex')
    );
    await db
        .update(users)
        .set({
            totpEnabledAt: new Date(),
            totpLastStep: step,
            backupCodes: backupCodes.map(sha256),
        })
        .where(eq(users.id, user.id));
    res.json({ backupCodes });
});

accountRouter.post('/mfa/disable', limiter(10), async (req, res) => {
    const body = parseBody(z.strictObject({ password, code }), req);
    const user = res.locals.user;
    if (
        !user.totpEnabledAt ||
        !(await verifyPassword(user.passwordHash, body.password)) ||
        !(await useSecondFactor(user, body.code))
    ) {
        throw wrong();
    }
    await db
        .update(users)
        .set({ totpSecret: null, totpEnabledAt: null, backupCodes: [] })
        .where(eq(users.id, user.id));
    res.status(204).end();
});

export { accountRouter };
