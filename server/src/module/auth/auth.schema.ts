import { z } from 'zod';

const email = z.string().trim().toLowerCase().pipe(z.email().max(322));
const password = z.string().min(8).max(132);
const token = z.string().min(20).max(200);

const registerSchema = z.strictObject({
    firstName: z.string().trim().min(2).max(50),
    lastName: z.string().trim().max(50).optional(),
    email,
    password,
});

const loginSchema = z.strictObject({
    email,
    password: z.string().min(1).max(132),
    code: z.string().trim().max(32).optional(),
});

const emailSchema = z.strictObject({ email });
const verifyEmailSchema = z.strictObject({
    token,
    password: z.string().min(1).max(132),
});
const resetPasswordSchema = z.strictObject({ token, password });

export type RegisterInput = z.infer<typeof registerSchema>;
export type LoginInput = z.infer<typeof loginSchema>;
export type VerifyEmailInput = z.infer<typeof verifyEmailSchema>;

export {
    registerSchema,
    loginSchema,
    emailSchema,
    verifyEmailSchema,
    resetPasswordSchema,
};
