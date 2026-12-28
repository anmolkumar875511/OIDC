const BASE = import.meta.env.VITE_API_URL ?? '/api/v1';

export class ApiError extends Error {
    constructor(
        readonly status: number,
        readonly code: string,
        message: string,
        readonly fields: Record<string, string[]> = {}
    ) {
        super(message);
    }
}

type Options = { method?: 'GET' | 'POST'; body?: object; token?: string };

export async function request<T>(
    path: string,
    { method, body, token }: Options = {}
): Promise<T> {
    const res = await fetch(BASE + path, {
        method: method ?? (body ? 'POST' : 'GET'),
        credentials: 'include',
        headers: {
            ...(body && { 'Content-Type': 'application/json' }),
            ...(token && { Authorization: `Bearer ${token}` }),
        },
        body: body && JSON.stringify(body),
    }).catch(() => {
        throw new ApiError(
            0,
            'NETWORK',
            'Cannot reach the server. Check your connection.'
        );
    });
    const data = res.status === 204 ? null : await res.json().catch(() => null);

    if (!res.ok) {
        const error = data?.error;
        const message =
            res.status === 429
                ? 'Too many tries. Wait a bit and retry.'
                : (error?.message ?? 'Something went wrong');
        throw new ApiError(
            res.status,
            error?.code ?? 'UNKNOWN',
            message,
            error?.fields
        );
    }
    return data as T;
}
