import nodemailer from 'nodemailer';
import { env } from '../config/env.js';
import { logger } from './logger.js';

type Mail = { to: string; subject: string; text: string };

const transport = env.SMTP_URL
    ? nodemailer.createTransport(env.SMTP_URL)
    : null;

export function sendMail(mail: Mail) {
    if (!transport) {
        logger.info({ mail }, 'SMTP_URL not set, printing email');
        return;
    }
    transport
        .sendMail({ from: env.MAIL_FROM, ...mail })
        .catch((err: unknown) =>
            logger.error({ err }, 'Email delivery failed')
        );
}
