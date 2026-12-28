import { ApiError, request } from './api';

let accessToken: string | null = null;
let pending: Promise<void> | null = null;

export const setAccessToken = (token: string | null) => {
    accessToken = token;
};

// The server revokes the session on token reuse, so refresh must never run in parallel, even across tabs.
function refresh() {
    pending ??= navigator.locks
        .request('auth-refresh', async () => {
            const data = await request<{ accessToken: string }>(
                '/auth/refresh',
                { method: 'POST' }
            );
            setAccessToken(data.accessToken);
        })
        .finally(() => {
            pending = null;
        });
    return pending!;
}

const isUnauthorized = (error: unknown) =>
    error instanceof ApiError && error.status === 401;

export async function hasSession() {
    if (accessToken) return true;
    try {
        await refresh();
        return true;
    } catch (error) {
        if (isUnauthorized(error)) return false;
        throw error;
    }
}

export async function authRequest<T>(path: string): Promise<T> {
    if (!accessToken) await refresh();
    try {
        return await request<T>(path, { token: accessToken! });
    } catch (error) {
        if (!isUnauthorized(error)) throw error;
        await refresh();
        return request<T>(path, { token: accessToken! });
    }
}
