import type { Request } from 'express';
import { rateLimit } from 'express-rate-limit';

export const limiter = (
    limit: number,
    windowMinutes = 15,
    keyGenerator?: (req: Request) => string
) =>
    rateLimit({
        ...(keyGenerator && { keyGenerator }),
        windowMs: windowMinutes * 60 * 1000,
        limit,
        standardHeaders: 'draft-8',
        legacyHeaders: false,
        message: {
            error: { code: 'RATE_LIMITED', message: 'Too many requests' },
        },
    });
