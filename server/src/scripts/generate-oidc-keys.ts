import fs from 'node:fs';
import path from 'node:path';
import {
    generateKeyPair,
    exportSPKI,
    exportPKCS8,
    exportJWK,
    calculateJwkThumbprint,
} from 'jose';

async function generateOidcKeys() {
    const { publicKey, privateKey } = await generateKeyPair('RS256', {
        modulusLength: 2048,
        extractable: true,
    });

    const publicPem = await exportSPKI(publicKey);
    const privatePem = await exportPKCS8(privateKey);

    const keysDir = path.resolve('keys');

    fs.mkdirSync(keysDir, { recursive: true });

    fs.writeFileSync(path.join(keysDir, 'public.pem'), publicPem);

    fs.writeFileSync(path.join(keysDir, 'private.pem'), privatePem, {
        mode: 0o600,
    });

    const publicJwk = await exportJWK(publicKey);
    const kid = await calculateJwkThumbprint(publicJwk, 'sha256');

    const jwks = {
        keys: [
            {
                ...publicJwk,
                kid,
                use: 'sig',
                alg: 'RS256',
            },
        ],
    };

    fs.writeFileSync(
        path.join(keysDir, 'jwks.json'),
        JSON.stringify(jwks, null, 2)
    );

    console.log('OIDC keys generated successfully.');
}

generateOidcKeys().catch((error) => {
    console.error('Key generation failed:', error);
    process.exit(1);
});
