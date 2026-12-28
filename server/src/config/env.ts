import 'dotenv/config';
import { z } from 'zod';

const schema = z.object({
    NODE_ENV: z
        .enum(['development', 'test', 'production'])
        .default('development'),
    PORT: z.coerce.number().int().positive().default(5000),
    DATABASE_URL: z.url(),
    JWT_ACCESS_TOKEN: z.string().min(32),
    ACCESS_TOKEN_TTL_MINUTES: z.coerce.number().int().positive().default(15),
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(7),
    TRUST_PROXY: z.coerce.number().int().min(0).default(0),
    CLIENT_URL: z.url(),
});

const parsed = schema.safeParse(process.env);

if (!parsed.success) {
    console.error(
        'Inavalid environment variables:\n',
        z.prettifyError(parsed.error)
    );
    process.exit(1);
}

export const env = parsed.data;
