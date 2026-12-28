import type { CookieOptions, Request, Response } from 'express';
import { env } from '../../config/env.js';
import * as schema from './auth.schema.js';
import * as service from './auth.service.js';
import { parseBody } from '../../middlewares/validate.js';

const COOKIE = 'refresh_token';
const cookieOptions: CookieOptions = {
    httpOnly: true,
    secure: env.NODE_ENV === 'production',
    sameSite: 'strict',
    path: 'api/v1/auth',
};

async function register(req: Request, res: Response) {
    await service.register(parseBody(schema.registerSchema, req));
    res.status(202).json({ message: 'Check your email and continue' });
}

async function verifyEmail(req: Request, res: Response) {
    await service.verifyEmail(parseBody(schema.tokenSchema, req).token);
    res.json({ message: 'Email verified' });
}

async function resendVerification(req: Request, res: Response) {
    await service.resendVerification(parseBody(schema.emailSchema, req).email);
    res.status(202).json({
        message: 'If account needs verification, email was sent',
    });
}

async function login(req: Request, res: Response) {
    const { refreshToken, expiresAt, accessToken, user } = await service.login(
        parseBody(schema.loginSchema, req)
    );
    res.cookie(COOKIE, refreshToken, {
        ...cookieOptions,
        expires: expiresAt,
    }).json({ accessToken, user });
}

async function refresh(req: Request, res: Response) {
    const token = req.cookies?.[COOKIE];
    const { refreshToken, expiresAt, accessToken } =
        await service.refresh(token);
    res.cookie(COOKIE, refreshToken, {
        ...cookieOptions,
        expires: expiresAt,
    }).json({ accessToken });
}

async function logout(req: Request, res: Response) {
    const token = req.cookies?.[COOKIE];
    if (token) {
        await service.logout(token);
    }
    res.clearCookie(COOKIE, cookieOptions).status(204).end();
}

async function forgotPassword(req: Request, res: Response) {
    await service.forgotPassword(parseBody(schema.emailSchema, req).email);
    res.status(202).json({
        message: 'If this account exists, a reset link was sent',
    });
}

async function resetPassword(req: Request, res: Response) {
    const { token, password } = parseBody(schema.resetPasswordSchema, req);
    await service.resetPassword(token, password);
    res.clearCookie(COOKIE, cookieOptions).json({
        message: 'Password updated, please log in',
    });
}

async function getMe(_req: Request, res: Response) {
    res.json({ user: await service.getUser(res.locals.userId) });
}

export {
    register,
    verifyEmail,
    resendVerification,
    login,
    refresh,
    logout,
    forgotPassword,
    resetPassword,
    getMe,
};
