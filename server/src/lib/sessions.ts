import { and, eq, isNull } from 'drizzle-orm';
import type { AnyPgColumn } from 'drizzle-orm/pg-core';
import { randomUUID } from 'node:crypto';
import { db } from '../db/index.js';
import {
    authCodes,
    clients,
    clientSessions,
    refreshTokens,
    sessions,
} from '../db/schema.js';
import { logger } from './logger.js';
import { signJwt } from './oidc.js';

async function sessionInfo(sid: string, userId: string) {
    const row = await db.query.sessions.findFirst({
        where: and(
            eq(sessions.familyId, sid),
            eq(sessions.userId, userId),
            isNull(sessions.revokedAt)
        ),
    });
    return row && row.expiresAt > new Date()
        ? { authTime: row.authTime, expiresAt: row.expiresAt }
        : null;
}

async function notify(uri: string, token: string, attempt = 1): Promise<void> {
    try {
        const res = await fetch(uri, {
            method: 'POST',
            body: new URLSearchParams({ logout_token: token }),
            redirect: 'error',
            signal: AbortSignal.timeout(5_000),
        });
        if (!res.ok) throw new Error(`Status ${res.status}`);
    } catch (err) {
        if (attempt < 3) {
            setTimeout(() => notify(uri, token, attempt + 1), attempt * 2_000);
        } else {
            logger.error({ err, uri }, 'Back-channel logout failed');
        }
    }
}

async function endSessions(userId: string, sid?: string) {
    const only = (user: AnyPgColumn, id: AnyPgColumn) =>
        and(eq(user, userId), sid ? eq(id, sid) : undefined);

    await db.delete(sessions).where(only(sessions.userId, sessions.familyId));
    await db
        .delete(refreshTokens)
        .where(only(refreshTokens.userId, refreshTokens.sid));
    await db.delete(authCodes).where(only(authCodes.userId, authCodes.sid));
    const reached = await db
        .delete(clientSessions)
        .where(only(clientSessions.userId, clientSessions.sid))
        .returning();

    for (const link of reached) {
        const client = await db.query.clients.findFirst({
            where: eq(clients.id, link.clientId),
        });
        if (!client?.backchannelLogoutUri) continue;
        const token = await signJwt(
            {
                sid: link.sid,
                jti: randomUUID(),
                events: {
                    'http://schemas.openid.net/event/backchannel-logout': {},
                },
            },
            { sub: userId, aud: client.id, typ: 'logout+jwt' }
        );
        void notify(client.backchannelLogoutUri, token);
    }
}

export { sessionInfo, endSessions };
