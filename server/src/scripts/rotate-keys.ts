import fs from 'node:fs/promises';
import path from 'node:path';
import { calculateJwkThumbprint, exportJWK, generateKeyPair } from 'jose';
import { env } from '../config/env.js';

const { privateKey } = await generateKeyPair('RS256', { extractable: true });
const jwk = await exportJWK(privateKey);
const key = {
    ...jwk,
    kid: await calculateJwkThumbprint(jwk),
    use: 'sig',
    alg: 'RS256',
};

const old = await fs
    .readFile(env.OIDC_KEYS_PATH, 'utf8')
    .then((text) => JSON.parse(text).keys)
    .catch((err) => {
        if (err.code === 'ENOENT') return [];
        throw err;
    });

await fs.mkdir(path.dirname(env.OIDC_KEYS_PATH), { recursive: true });
const temp = `${env.OIDC_KEYS_PATH}.tmp`;
await fs.writeFile(temp, JSON.stringify({ keys: [key, ...old].slice(0, 2) }), {
    mode: 0o600,
});
await fs.rename(temp, env.OIDC_KEYS_PATH);
console.log(`Now signing with key ${key.kid}`);
