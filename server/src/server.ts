import 'dotenv/config';
import { createServer } from 'node:http';
import { createApplication } from './app.js';
import { env } from './config/env.js';

async function main() {
    const server = createServer(createApplication());

    server.listen(env.PORT, () => {
        console.log(
            `Server is running at http://127.0.0.1:${env.PORT} [${env.NODE_ENV}]`
        );
    });
}

main();
