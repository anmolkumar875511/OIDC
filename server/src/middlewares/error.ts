import type { ErrorRequestHandler, RequestHandler } from 'express';
import { z } from 'zod';
import { AppError } from '../lib/error.js';
import { logger } from '../lib/logger.js';

const notFound: RequestHandler = () => {
    throw new AppError(404, 'Route not found', 'NOT_FOUND');
};

const errorHandler: ErrorRequestHandler = (err, req_, res, next) => {
    if (res.headersSent) {
        return next(err);
    }

    if (err instanceof z.ZodError) {
        const { formErrors, fieldErrors } = z.flattenError(err);
        res.status(400).json({
            error: {
                code: 'VALIDATION_ERROR',
                message: 'Invalid Input',
                formErrors,
                fields: fieldErrors,
            },
        });
        return;
    }

    if (err instanceof AppError) {
        res.status(err.status).json({
            error: {
                code: err.code,
                message: err.message,
            },
        });
        return;
    }

    if (typeof err?.status === 'number' && err.status < 500) {
        res.status(err.status).json({
            error: {
                code: 'BAD_REQUEST',
                message: 'Bad request',
            },
        });
        return;
    }

    logger.error(
        {
            name: err?.name,
            // Driver errors sit in `cause`; the wrapper message carries SQL params
            message: err?.cause?.message ?? err?.message,
            stack: err?.stack
                ?.split('\n')
                .filter((line: string) => line.trimStart().startsWith('at '))
                .slice(0, 8),
        },
        'Unhandled error'
    );

    res.status(500).json({
        error: {
            code: 'INTERNAL',
            message: 'Something went wrong',
        },
    });
};

export { notFound, errorHandler };
