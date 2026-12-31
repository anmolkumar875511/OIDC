import {
    pgTable,
    uuid,
    varchar,
    text,
    timestamp,
    index,
    pgEnum,
    integer,
    primaryKey,
} from 'drizzle-orm/pg-core';

function tz(name: string) {
    return timestamp(name, { withTimezone: true });
}

function id() {
    return uuid('id').primaryKey().defaultRandom();
}

export const roleType = pgEnum('role_type', ['user', 'admin']);
export const tokenType = pgEnum('token_type', [
    'verify_email',
    'reset_password',
]);

const users = pgTable('users', {
    id: id(),
    firstName: varchar('first_name', { length: 50 }).notNull(),
    lastName: varchar('last_name', { length: 50 }),
    email: varchar('email', { length: 322 }).notNull().unique(),
    role: roleType('role').notNull().default('user'),
    passwordHash: text('password_hash').notNull(),
    emailVerifiedAt: tz('email_verified_at'),
    totpSecret: text('totp_secret'),
    totpEnabledAt: tz('totp_enabled_at'),
    totpLastStep: integer('totp_last_step').notNull().default(0),
    backupCodes: text('backup_codes').array().notNull().default([]),
    createdAt: tz('created_at').notNull().defaultNow(),
    updatedAt: tz('updated_at')
        .notNull()
        .defaultNow()
        .$onUpdate(() => new Date()),
});

const sessions = pgTable(
    'sessions',
    {
        id: id(),
        userId: uuid('user_id')
            .notNull()
            .references(() => users.id, { onDelete: 'cascade' }),
        familyId: uuid('family_id').notNull(),
        tokenHash: text('token_hash').notNull().unique(),
        createdAt: tz('created_at').notNull().defaultNow(),
        expiresAt: tz('expires_at').notNull(),
        revokedAt: tz('revoked_at'),
        authTime: tz('auth_time').notNull().defaultNow(),
    },
    (t) => [
        index('sessions_users_idx').on(t.userId),
        index('sessions_family_idx').on(t.familyId),
    ]
);

const oneTimeTokens = pgTable(
    'one_time_tokens',
    {
        id: id(),
        userId: uuid('user_id')
            .notNull()
            .references(() => users.id, { onDelete: 'cascade' }),
        type: tokenType().notNull(),
        tokenHash: text('token_hash').notNull().unique(),
        createdAt: tz('created_at').notNull().defaultNow(),
        expiresAt: tz('expires_at').notNull(),
    },
    (t) => [index('one_time_tokens_users_type_idx').on(t.userId, t.type)]
);

const clients = pgTable('oauth_clients', {
    id: text('id').primaryKey(),
    name: varchar('name', { length: 100 }).notNull(),
    secretHash: text('secret_hash'),
    redirectUris: text('redirect_uris').array().notNull(),
    postLogoutUris: text('post_logout_uris').array().notNull(),
    backchannelLogoutUri: text('backchannel_logout_uri'),
    createdAt: tz('created_at').notNull().defaultNow(),
});

const clientSessions = pgTable(
    'oauth_client_sessions',
    {
        sid: uuid('sid').notNull(),
        clientId: text('client_id')
            .notNull()
            .references(() => clients.id, { onDelete: 'cascade' }),
        userId: uuid('user_id')
            .notNull()
            .references(() => users.id, { onDelete: 'cascade' }),
    },
    (t) => [primaryKey({ columns: [t.sid, t.clientId] })]
);

const authCodes = pgTable('oauth_codes', {
    codeHash: text('code_hash').primaryKey(),
    grantId: uuid('grant_id').notNull(),
    clientId: text('client_id')
        .notNull()
        .references(() => clients.id, { onDelete: 'cascade' }),
    userId: uuid('user_id')
        .notNull()
        .references(() => users.id, { onDelete: 'cascade' }),
    sid: uuid('sid').notNull(),
    scope: text('scope').notNull(),
    authTime: tz('auth_time').notNull(),
    expiresAt: tz('expires_at').notNull(),
    redirectUri: text('redirect_uri').notNull(),
    codeChallenge: text('code_challenge').notNull(),
    nonce: text('nonce'),
    usedAt: tz('used_at'),
});

const refreshTokens = pgTable(
    'oauth_refresh_tokens',
    {
        tokenHash: text('token_hash').primaryKey(),
        grantId: uuid('grant_id').notNull(),
        clientId: text('client_id')
            .notNull()
            .references(() => clients.id, { onDelete: 'cascade' }),
        userId: uuid('user_id')
            .notNull()
            .references(() => users.id, { onDelete: 'cascade' }),
        sid: uuid('sid').notNull(),
        scope: text('scope').notNull(),
        authTime: tz('auth_time').notNull(),
        expiresAt: tz('expires_at').notNull(),
        revokedAt: tz('revoked_at'),
    },
    (t) => [
        index('oauth_refresh_grant_idx').on(t.grantId),
        index('oauth_refresh_sid_idx').on(t.sid),
    ]
);

export {
    users,
    sessions,
    oneTimeTokens,
    clients,
    clientSessions,
    authCodes,
    refreshTokens,
};
export type User = typeof users.$inferSelect;
