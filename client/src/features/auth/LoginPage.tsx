import { Link, useNavigate } from '@tanstack/react-router';
import { AuthLayout } from '@/components/AuthLayout';
import { Field, Form } from '@/components/ui';
import { authApi } from './api';
import { useSubmit } from './useSubmit';

export function LoginPage() {
    const navigate = useNavigate();
    const form = useSubmit(async ({ email, password }) => {
        await authApi.login({ email, password });
        await navigate({ to: '/dashboard' });
    });

    return (
        <AuthLayout
            title="Log in"
            footer={
                <>
                    New here? <Link to="/register">Create an account</Link>
                </>
            }
        >
            <Form {...form} submitLabel="Log in">
                <Field
                    label="Email"
                    name="email"
                    type="email"
                    autoComplete="email"
                />
                <Field
                    label="Password"
                    name="password"
                    type="password"
                    autoComplete="current-password"
                />
                <Link
                    to="/forgot-password"
                    className="justify-self-end text-sm"
                >
                    Forgot password?
                </Link>
            </Form>
            {form.error?.code === 'EMAIL_NOT_VERIFIED' && (
                <Link to="/resend-verification">
                    Send a new verification email
                </Link>
            )}
        </AuthLayout>
    );
}
