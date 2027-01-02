import { and, eq, isNull } from 'drizzle-orm';
import { randomUUID } from 'node:crypto';
import { env } from '../../config/env.js';
import { db } from '../../db/index.js';
import { sessions, users } from '../../db/schema.js';
import {
    hashPassword,
    randomToken,
    sha256,
    signAccessToken,
    verifyPassword,
} from '../../lib/crypto.js';
import { AppError } from '../../lib/error.js';
import { useSecondFactor } from '../../lib/mfa.js';
import { endSessions } from '../../lib/sessions.js';
import { sendPasswordResetMail, sendVerificationMail } from './auth.mail.js';
import type {
    LoginInput,
    RegisterInput,
    VerifyEmailInput,
} from './auth.schema.js';
import { consumeToken, issueToken } from './auth.token.js';

const dummyHash = hashPassword(randomToken());

const invalidSession = () =>
    new AppError(401, 'Session expired, please log in', 'INVALID_SESSION');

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
        const [user] = await tx
            .select()
            .from(users)
            .where(eq(users.id, userId))
            .for('update');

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

async function login(
    { email, password, code }: LoginInput,
    previousToken: string | undefined
) {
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

    if (user.totpEnabledAt) {
        if (!code) {
            throw new AppError(401, 'Enter your code', 'MFA_REQUIRED');
        }
        if (!(await useSecondFactor(user, code))) {
            throw new AppError(401, 'Wrong code', 'MFA_INVALID');
        }
    }

    const previous = previousToken
        ? await findSession(previousToken)
        : undefined;
    const reuse =
        previous?.userId === user.id &&
        !previous.revokedAt &&
        previous.expiresAt > new Date();
    if (previous && !reuse) {
        await endSessions(previous.userId, previous.familyId);
    }
    if (reuse) {
        await revokeFamily(previous.familyId);
    }
    const familyId = reuse ? previous.familyId : randomUUID();

    const expiresAt = new Date(
        Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000
    );
    const refreshToken = randomToken();
    await db.insert(sessions).values({
        userId: user.id,
        familyId,
        authTime: new Date(),
        expiresAt,
        tokenHash: sha256(refreshToken),
    });

    return {
        refreshToken,
        expiresAt,
        accessToken: await signAccessToken(user.id, familyId),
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
            authTime: session.authTime,
            tokenHash: sha256(nextToken),
        });
        return {
            refreshToken: nextToken,
            expiresAt: session.expiresAt,
            accessToken: await signAccessToken(
                session.userId,
                session.familyId
            ),
        };
    });

    if (!result) {
        await endSessions(session.userId, session.familyId);
        throw invalidSession();
    }
    return result;
}

async function logout(refreshToken: string) {
    const session = await findSession(refreshToken);
    if (session) await endSessions(session.userId, session.familyId);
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
    const userId = await db.transaction(async (tx) => {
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
        return userId;
    });
    await endSessions(userId);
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
};
