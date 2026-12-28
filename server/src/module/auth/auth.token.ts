import { and, eq, gt } from 'drizzle-orm';
import { db, type Transaction } from '../../db/index.js';
import { oneTimeTokens, tokenType } from '../../db/schema.js';
import { randomToken, sha256 } from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';

type TokenType = (typeof tokenType.enumValues)[number];

const TTL_MS: Record<TokenType, number> = {
    verify_email: 24 * 60 * 60 * 1000,
    reset_password: 15 * 60 * 1000,
};

async function issueToken(userId: string, type: TokenType) {
    const token = randomToken();
    await db.transaction(async (tx) => {
        await tx
            .delete(oneTimeTokens)
            .where(
                and(
                    eq(oneTimeTokens.userId, userId),
                    eq(oneTimeTokens.type, type)
                )
            );
        await tx.insert(oneTimeTokens).values({
            userId,
            type,
            tokenHash: sha256(token),
            expiresAt: new Date(Date.now() + TTL_MS[type]),
        });
    });
    return token;
}

async function consumeToken(tx: Transaction, token: string, type: TokenType) {
    const [row] = await tx
        .delete(oneTimeTokens)
        .where(
            and(
                eq(oneTimeTokens.tokenHash, sha256(token)),
                eq(oneTimeTokens.type, type),
                gt(oneTimeTokens.expiresAt, new Date())
            )
        )
        .returning({ userId: oneTimeTokens.userId });

    if (!row) {
        throw new AppError(400, 'Invalid or expired token', 'INVALID_TOKEN');
    }
    return row.userId;
}

export { issueToken, consumeToken };
