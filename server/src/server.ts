import { createServer } from 'node:http';
import { createApplication } from './app.js';
import { env } from './config/env.js';
import { pool } from './db/index.js';
import { logger } from './lib/logger.js';

const server = createServer(createApplication());

server.listen(env.PORT, () => logger.info(`API listening on port ${env.PORT}`));

function shutdown(signal: string) {
    logger.info(`${signal} received, shutting down`);
    server.close(async () => {
        await pool.end();
        process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
}

process.once('SIGTERM', () => shutdown('SIGTERM'));
process.once('SIGINT', () => shutdown('SIGINT'));
