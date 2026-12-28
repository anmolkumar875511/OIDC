import { and, eq, isNull } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { env } from '../../config/env.js';
import { db } from '../../db/index.js';
import { sessions, users, type User } from '../../db/schema.js';
import {
    hashPassword,
    randomToken,
    sha256,
    signAccessToken,
    verifyPassword,
} from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';
import { sendPasswordResetMail, sendVerificationMail } from './auth.mail.js';
import type {
    LoginInput,
    RegisterInput,
    VerifyEmailInput,
} from './auth.schema.js';
import { consumeToken, issueToken } from './auth.token.js';

// Keeps login timing equal for unknown emails
const dummyHash = hashPassword(randomToken());

const invalidSession = () =>
    new AppError(401, 'Session expired, please log in', 'INVALID_SESSION');

function toPublicUser(user: User) {
    return {
        id: user.id,
        firstName: user.firstName,
        lastName: user.lastName,
        email: user.email,
        emailVerified: user.emailVerifiedAt !== null,
    };
}

function findByEmail(email: string) {
    return db.query.users.findFirst({ where: eq(users.email, email) });
}

function findSession(refreshToken: string) {
    return db.query.sessions.findFirst({
        where: eq(sessions.tokenHash, sha256(refreshToken)),
    });
}

async function revokeFamily(familyId: string) {
    await db
        .update(sessions)
        .set({ revokedAt: new Date() })
        .where(
            and(eq(sessions.familyId, familyId), isNull(sessions.revokedAt))
        );
}

async function register({
    firstName,
    lastName,
    email,
    password,
}: RegisterInput) {
    const profile = {
        firstName,
        lastName: lastName || null,
        passwordHash: await hashPassword(password),
    };

    let [user] = await db
        .insert(users)
        .values({ ...profile, email })
        .onConflictDoNothing({ target: users.email })
        .returning();

    // Safe to overwrite: verification asks for this password again
    user ??= (
        await db
            .update(users)
            .set(profile)
            .where(and(eq(users.email, email), isNull(users.emailVerifiedAt)))
            .returning()
    )[0];

    if (user) {
        sendVerificationMail(email, await issueToken(user.id, 'verify_email'));
    }
}

async function verifyEmail({ token, password }: VerifyEmailInput) {
    await db.transaction(async (tx) => {
        const userId = await consumeToken(tx, token, 'verify_email');
        // Row lock stops a parallel register from swapping the password
        const [user] = await tx
            .select()
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

        // Throwing rolls back, so the token survives a typo
        if (!user || !(await verifyPassword(user.passwordHash, password))) {
            throw new AppError(400, 'Wrong password', 'WRONG_PASSWORD');
        }
        await tx
            .update(users)
            .set({ emailVerifiedAt: new Date() })
            .where(eq(users.id, userId));
    });
}

async function resendVerification(email: string) {
    const user = await findByEmail(email);
    if (user && !user.emailVerifiedAt) {
        sendVerificationMail(email, await issueToken(user.id, 'verify_email'));
    }
}

async function login({ email, password }: LoginInput) {
    const user = await findByEmail(email);
    const valid = await verifyPassword(
        user?.passwordHash ?? (await dummyHash),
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
        expiresAt,
        tokenHash: sha256(refreshToken),
    });

    return {
        refreshToken,
        expiresAt,
        accessToken: await signAccessToken(user.id),
        user: toPublicUser(user),
    };
}

async function refresh(refreshToken: string | undefined) {
    if (!refreshToken) throw invalidSession();

    const session = await findSession(refreshToken);
    if (!session || session.expiresAt <= new Date()) throw invalidSession();

    const result = await db.transaction(async (tx) => {
        const [claimed] = await tx
            .update(sessions)
            .set({ revokedAt: new Date() })
            .where(and(eq(sessions.id, session.id), isNull(sessions.revokedAt)))
            .returning();
        if (!claimed) return null;

        const nextToken = randomToken();
        await tx.insert(sessions).values({
            userId: session.userId,
            familyId: session.familyId,
            expiresAt: session.expiresAt,
            tokenHash: sha256(nextToken),
        });
        return {
            refreshToken: nextToken,
            expiresAt: session.expiresAt,
            accessToken: await signAccessToken(session.userId),
        };
    });

    // A reused token means it may be stolen
    if (!result) {
        await revokeFamily(session.familyId);
        throw invalidSession();
    }
    return result;
}

async function logout(refreshToken: string) {
    const session = await findSession(refreshToken);
    if (session) await revokeFamily(session.familyId);
}

async function forgotPassword(email: string) {
    const user = await findByEmail(email);
    if (user) {
        sendPasswordResetMail(
            email,
            await issueToken(user.id, 'reset_password')
        );
    }
}

async function resetPassword(token: string, password: string) {
    const passwordHash = await hashPassword(password);
    await db.transaction(async (tx) => {
        const userId = await consumeToken(tx, token, 'reset_password');
        const user = await tx.query.users.findFirst({
            where: eq(users.id, userId),
        });
        await tx
            .update(users)
            .set({
                passwordHash,
                emailVerifiedAt: user?.emailVerifiedAt ?? new Date(),
            })
            .where(eq(users.id, userId));
        await tx.delete(sessions).where(eq(sessions.userId, userId));
    });
}

async function getUser(id: string) {
    const user = await db.query.users.findFirst({ where: eq(users.id, id) });
    if (!user) {
        throw new AppError(401, 'Authentication required', 'UNAUTHORIZED');
    }
    return toPublicUser(user);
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
