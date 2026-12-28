import { drizzle } from 'drizzle-orm/node-postgres';
import { Pool } from 'pg';
import * as schema from './schema.js';
import { env } from '../config/env.js';
import { logger } from '../lib/logger.js';

const pool = new Pool({
    connectionString: env.DATABASE_URL,
    connectionTimeoutMillis: 5_000,
});

pool.on('error', (err) => logger.error({ err }, 'Postgres pool error'));

const db = drizzle(pool, { schema });

type Transaction = Parameters<Parameters<typeof db.transaction>[0]>[0];

export { pool, db };
export type { Transaction };
