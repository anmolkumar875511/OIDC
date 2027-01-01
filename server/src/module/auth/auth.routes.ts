import { Router } from 'express';
import * as controller from './auth.controller.js';
import { requireAuth } from '../../middlewares/auth.js';
import { limiter } from '../../middlewares/rateLimit.js';

const authRouter = Router();

authRouter.post('/register', limiter(5), controller.register);
authRouter.post('/verify-email', limiter(10), controller.verifyEmail);
authRouter.post(
    '/resend-verification',
    limiter(3),
    controller.resendVerification
);
authRouter.post(
    '/login',
    limiter(10),
    limiter(20, 15, (req) => String(req.body?.email.trim().toLowerCase())),
    controller.login
);
authRouter.post('/refresh', limiter(60), controller.refresh);
authRouter.post('/logout', controller.logout);
authRouter.post('/forgot-password', limiter(3), controller.forgotPassword);
authRouter.post('/reset-password', limiter(5), controller.resetPassword);

export { authRouter };
