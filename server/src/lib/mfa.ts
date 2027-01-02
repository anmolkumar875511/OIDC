import { and, arrayContains, eq, lt, sql } from 'drizzle-orm';
import {
    createCipheriv,
    createDecipheriv,
    createHmac,
    randomBytes,
    timingSafeEqual,
} from 'node:crypto';
import { env } from '../config/env.js';
import { db } from '../db/index.js';
import { users, type User } from '../db/schema.js';
import { sha256 } from './crypto.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const key = Buffer.from(env.ENCRYPTION_KEY, 'hex');

function newSecret() {
    return Array.from(randomBytes(32), (b) => ALPHABET[b % 32]).join('');
}

function decode(secret: string) {
    const bits = [...secret]
        .map((c) => ALPHABET.indexOf(c).toString(2).padStart(5, '0'))
        .join('');
    return Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
}

function totp(secret: string, step: number) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const mac = createHmac('sha1', decode(secret)).update(counter).digest();
    const offset = mac[19]! & 15;
    const number = (mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
    return String(number).padStart(6, '0');
}

function encrypt(text: string) {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    const data = Buffer.concat([cipher.update(text), cipher.final()]);
    return Buffer.concat([iv, cipher.getAuthTag(), data]).toString('base64');
}

function decrypt(value: string) {
    const raw = Buffer.from(value, 'base64');
    const cipher = createDecipheriv('aes-256-gcm', key, raw.subarray(0, 12), {
        authTagLength: 16,
    });
    cipher.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([
        cipher.update(raw.subarray(28)),
        cipher.final(),
    ]).toString();
}

function matchStep(encrypted: string, code: string) {
    const secret = decrypt(encrypted);
    const now = Math.floor(Date.now() / 30_000);
    return [now - 1, now, now + 1].find(
        (step) =>
            code.length === 6 &&
            Buffer.byteLength(code) === 6 &&
            timingSafeEqual(Buffer.from(totp(secret, step)), Buffer.from(code))
    );
}

async function useSecondFactor(user: User, code: string) {
    const step = user.totpSecret ? matchStep(user.totpSecret, code) : undefined;
    const hash = sha256(code.toLowerCase());
    const rows = await db
        .update(users)
        .set(
            step
                ? { totpLastStep: step }
                : {
                      backupCodes: sql`array_remove(${users.backupCodes}, ${hash})`,
                  }
        )
        .where(
            and(
                eq(users.id, user.id),
                step
                    ? lt(users.totpLastStep, step)
                    : arrayContains(users.backupCodes, [hash])
            )
        )
        .returning({ id: users.id });
    return rows.length === 1;
}

export { useSecondFactor, matchStep, encrypt, totp, newSecret };
