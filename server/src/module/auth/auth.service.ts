import { and, eq, gt, isNull } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { env } from '../../config/env.js';
import { db } from '../../db/index.js';
import { oneTimeTokens, sessions, users } from '../../db/schema.js';
import {
    hashPassword,
    randomToken,
    sha256,
    signAccessToken,
    verifyPassword,
} from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';
import type { LoginInput, RegisterInput } from './auth.schema.js';

async function register({
    firstName,
    lastName,
    email,
    password,
}: RegisterInput) {
    const passwordHash = await hashPassword(password);

    let [user] = await db
        .insert(users)
        .values({ firstName, lastName, email, passwordHash })
        .onConflictDoNothing({ target: users.email })
        .returning();

    user ??= (
        await db
            .update(users)
            .set({ firstName, lastName, passwordHash })
            .where(and(eq(users.email, email), isNull(users.emailVerifiedAt)))
            .returning()
    )[0];

    if (user) {
        const token = randomToken();
        await db.transaction(async (tx) => {
            await tx
                .delete(oneTimeTokens)
                .where(
                    and(
                        eq(oneTimeTokens.userId, user.id),
                        eq(oneTimeTokens.type, 'verify_email')
                    )
                );
            await tx.insert(oneTimeTokens).values({
                userId: user.id,
                tokenHash: sha256(token),
                type: 'verify_email',
                expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
            });
        });
        // send email
    }
}

async function verifyEmail(token: string) {
    await db.transaction(async (tx) => {
        const [row] = await tx
            .delete(oneTimeTokens)
            .where(
                and(
                    eq(oneTimeTokens.tokenHash, sha256(token)),
                    eq(oneTimeTokens.type, 'verify_email'),
                    gt(oneTimeTokens.expiresAt, new Date())
                )
            )
            .returning({ userId: oneTimeTokens.userId });
        if (!row) {
            throw new AppError(
                400,
                'Invalid or expired token',
                'INVALID_TOKEN'
            );
        }
        const userId = row.userId;
        await tx
            .update(users)
            .set({ emailVerifiedAt: new Date() })
            .where(eq(users.id, userId));
    });
}

async function resendVerification(email: string) {
    const user = await db.query.users.findFirst({
        where: eq(users.email, email),
    });
    if (user && !user.emailVerifiedAt) {
        const token = randomToken();
        await db.transaction(async (tx) => {
            await tx
                .delete(oneTimeTokens)
                .where(
                    and(
                        eq(oneTimeTokens.userId, user.id),
                        eq(oneTimeTokens.type, 'verify_email')
                    )
                );
            await tx.insert(oneTimeTokens).values({
                userId: user.id,
                tokenHash: sha256(token),
                type: 'verify_email',
                expiresAt: new Date(Date.now() + 24 * 60 * 60 * 1000),
            });
        });
        // send email
    }
}

async function login({ email, password }: LoginInput) {
    const user = await db.query.users.findFirst({
        where: eq(users.email, email),
    });
    const dummyHash = await hashPassword(randomToken());
    const valid = await verifyPassword(
        user?.passwordHash ?? dummyHash,
        password
    );

    if (!user || !valid) {
        throw new AppError(
            401,
            'Invalid email or password',
            'INVALID_CREDENTIALS'
        );
    }

    if (!user.emailVerifiedAt) {
        throw new AppError(403, 'Email is not verified', 'EMAIL_NOT_VERIFIED');
    }

    const expiresAt = new Date(
        Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000
    );
    const refreshToken = randomToken();
    await db.insert(sessions).values({
        userId: user.id,
        familyId: randomUUID(),
        expiresAt: expiresAt,
        tokenHash: sha256(refreshToken),
    });

    return {
        refreshToken,
        expiresAt,
        accessToken: await signAccessToken(user.id),
        user: {
            id: user.id,
            firstName: user.firstName,
            lastName: user.lastName,
            email: user.email,
            emailVerified: user.emailVerifiedAt !== null,
        },
    };
}

async function refresh(refreshToken: string) {
    if (!refreshToken) {
        throw new AppError(
            401,
            'Session expired, please log in',
            'INVALID_SESSION'
        );
    }
    const session = await db.query.sessions.findFirst({
        where: eq(sessions.tokenHash, sha256(refreshToken)),
    });

    if (!session || session.expiresAt <= new Date()) {
        throw new AppError(
            401,
            'Session expired, please log in',
            'INVALID_SESSION'
        );
    }

    const result = await db.transaction(async (tx) => {
        const [claimed] = await tx
            .update(sessions)
            .set({ revokedAt: new Date() })
            .where(and(eq(sessions.id, session.id), isNull(sessions.revokedAt)))
            .returning();
        if (claimed) {
            const newRefreshToken = randomToken();
            await tx.insert(sessions).values({
                userId: session.userId,
                familyId: session.familyId,
                expiresAt: session.expiresAt,
                tokenHash: sha256(newRefreshToken),
            });
            return {
                refreshToken: newRefreshToken,
                expiresAt: session.expiresAt,
                accessToken: await signAccessToken(session.userId),
            };
        }
        return null;
    });

    if (!result) {
        await db
            .update(sessions)
            .set({ revokedAt: new Date() })
            .where(
                and(
                    eq(sessions.familyId, sessions.familyId),
                    isNull(sessions.revokedAt)
                )
            );
        throw new AppError(
            401,
            'Session expired, please log in',
            'INVALID_SESSION'
        );
    }
    return result;
}

async function logout(refreshToken: string) {
    const session = await db.query.sessions.findFirst({
        where: eq(sessions.tokenHash, sha256(refreshToken)),
    });
    if (session) {
        await db
            .update(sessions)
            .set({ revokedAt: new Date() })
            .where(
                and(
                    eq(sessions.familyId, sessions.familyId),
                    isNull(sessions.revokedAt)
                )
            );
    }
}

async function forgotPassword(email: string) {
    const user = await db.query.users.findFirst({
        where: eq(users.email, email),
    });
    if (user) {
        const token = randomToken();
        await db.transaction(async (tx) => {
            await tx
                .delete(oneTimeTokens)
                .where(
                    and(
                        eq(oneTimeTokens.userId, user.id),
                        eq(oneTimeTokens.type, 'reset_password')
                    )
                );
            await tx.insert(oneTimeTokens).values({
                userId: user.id,
                tokenHash: sha256(token),
                type: 'reset_password',
                expiresAt: new Date(Date.now() + 15 * 60 * 1000),
            });
        });
        // send email
    }
}

async function resetPassword(token: string, password: string) {
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
        const [row] = await tx
            .delete(oneTimeTokens)
            .where(
                and(
                    eq(oneTimeTokens.tokenHash, sha256(token)),
                    eq(oneTimeTokens.type, 'reset_password'),
                    gt(oneTimeTokens.expiresAt, new Date())
                )
            )
            .returning({ userdId: oneTimeTokens.userId });

        if (!row) {
            throw new AppError(
                400,
                'Invalid or expired token',
                'INVALID_TOKEN'
            );
        }
        const user = await tx.query.users.findFirst({
            where: eq(users.id, row.userdId),
        });
        await tx
            .update(users)
            .set({
                passwordHash,
                emailVerifiedAt: user?.emailVerifiedAt ?? new Date(),
            })
            .where(eq(users.id, row.userdId));
        await tx.delete(sessions).where(eq(sessions.userId, row.userdId));
    });
}

async function getUser(id: string) {
    const user = await db.query.users.findFirst({ where: eq(users.id, id) });
    if (!user) {
        throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
    }
    return {
        id: user.id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        emailVerified: user.emailVerifiedAt !== null,
    };
}

export {
    forgotPassword,
    login,
    logout,
    refresh,
    register,
    resendVerification,
    resetPassword,
    verifyEmail,
    getUser,
};
