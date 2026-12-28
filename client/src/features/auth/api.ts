import { request } from '@/lib/api';
import { authRequest, setAccessToken } from '@/lib/session';

export type User = {
    id: string;
    firstName: string;
    lastName: string | null;
    email: string;
    emailVerified: boolean;
};
type Credentials = { email: string; password: string };
type TokenPassword = { token: string; password: string };

export const authApi = {
    register: (body: Credentials & { firstName: string; lastName?: string }) =>
        request('/auth/register', { body }),
    async login(body: Credentials) {
        const data = await request<{ accessToken: string }>('/auth/login', {
            body,
        });
        setAccessToken(data.accessToken);
    },
    async logout() {
        await request('/auth/logout', { method: 'POST' });
        setAccessToken(null);
    },
    me: async () => (await authRequest<{ user: User }>('/auth/me')).user,
    verifyEmail: (body: TokenPassword) =>
        request('/auth/verify-email', { body }),
    resetPassword: (body: TokenPassword) =>
        request('/auth/reset-password', { body }),
    resendVerification: (email: string) =>
        request('/auth/resend-verification', { body: { email } }),
    forgotPassword: (email: string) =>
        request('/auth/forgot-password', { body: { email } }),
};
