import { createHash, randomBytes } from 'node:crypto';
import argon2 from 'argon2';

function hashPassword(password: string) {
    return argon2.hash(password, {
        type: argon2.argon2id,
        memoryCost: 19_456,
        timeCost: 2,
        parallelism: 1,
    });
}

function verifyPassword(hash: string, password: string) {
    return argon2.verify(hash, password);
}

function randomToken() {
    return randomBytes(32).toString('base64url');
}

function sha256(value: string) {
    return createHash('sha256').update(value).digest('hex');
}

export {
    hashPassword,
    verifyPassword,
    randomToken,
    sha256,
};

export {
    signAccessToken,
    verifyAccessToken,
} from './oidc.js';
