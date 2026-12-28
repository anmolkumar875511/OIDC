import 'dotenv/config';
import { z } from 'zod';

const schema = z
    .object({
        NODE_ENV: z
            .enum(['development', 'test', 'production'])
            .default('development'),
        PORT: z.coerce.number().int().positive().default(5000),
        DATABASE_URL: z.url(),
        JWT_ACCESS_SECRET: z.string().min(32),
        ACCESS_TOKEN_TTL_MINUTES: z.coerce
            .number()
            .int()
            .positive()
            .default(15),
        REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(7),
        TRUST_PROXY: z.coerce.number().int().min(0).default(0),
        CLIENT_URL: z.url(),
        SMTP_URL: z.url().optional(),
        MAIL_FROM: z.string().default('no-reply@localhost'),
        OIDC_ISSUER: z.url(),
        OIDC_AUDIENCE: z.url(),
        OIDC_PRIVATE_KEY_PATH: z.string().min(1),
        OIDC_PUBLIC_KEY_PATH: z.string().min(1),
        OIDC_JWKS_PATH: z.string().min(1),
    })
    .refine((value) => value.NODE_ENV !== 'production' || value.SMTP_URL, {
        path: ['SMTP_URL'],
        message: 'Required in production',
    });

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
    console.error(
        'Invalid environment variables:\n',
        z.prettifyError(parsed.error)
    );
    process.exit(1);
}

export const env = parsed.data;
