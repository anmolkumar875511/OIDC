import { env } from '../../config/env.js';
import { sendMail } from '../../lib/mailer.js';

function link(path: string, token: string) {
    const url = new URL(path, env.CLIENT_URL);
    url.hash = new URLSearchParams({ token }).toString();
    return url.href;
}

export function sendVerificationMail(to: string, token: string) {
    sendMail({
        to,
        subject: 'Verify your email',
        text: `Verify within 24 hours: ${link('/verify-email', token)}`,
    });
}

export function sendPasswordResetMail(to: string, token: string) {
    sendMail({
        to,
        subject: 'Reset your password',
        text: `Reset within 15 minutes: ${link('/reset-password', token)}`,
    });
}
