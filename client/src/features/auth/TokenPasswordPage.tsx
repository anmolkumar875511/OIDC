import { Link, useLocation } from '@tanstack/react-router';
import { AuthLayout } from '@/components/AuthLayout';
import { Field, Form } from '@/components/ui';
import { authApi } from './api';
import { useSubmit } from './useSubmit';

type Props = {
    title: string;
    hint: string;
    success: string;
    retry: '/resend-verification' | '/forgot-password';
    isNew?: boolean;
    action: (body: { token: string; password: string }) => Promise<unknown>;
};

function TokenPassword({ title, hint, success, retry, isNew, action }: Props) {
    const hash = useLocation({ select: (location) => location.hash });
    const token = new URLSearchParams(hash).get('token');
    const form = useSubmit(({ password }) =>
        action({ token: token!, password })
    );
    const newLink = <Link to={retry}>Get a new link</Link>;

    if (form.done)
        return (
            <AuthLayout
                title={success}
                footer={<Link to="/login">Log in</Link>}
            />
        );
    if (!token)
        return (
            <AuthLayout
                title="Link is incomplete"
                hint="Open the full link from your email."
                footer={newLink}
            />
        );

    return (
        <AuthLayout
            title={title}
            hint={hint}
            footer={form.error?.code === 'INVALID_TOKEN' && newLink}
        >
            <Form {...form} submitLabel={title}>
                <Field
                    label="Password"
                    name="password"
                    type="password"
                    minLength={isNew ? 8 : 1}
                    maxLength={132}
                    autoComplete={isNew ? 'new-password' : 'current-password'}
                />
            </Form>
        </AuthLayout>
    );
}

export const VerifyEmailPage = () => (
    <TokenPassword
        title="Verify email"
        hint="Enter the password you signed up with."
        success="Email verified"
        retry="/resend-verification"
        action={authApi.verifyEmail}
    />
);

export const ResetPasswordPage = () => (
    <TokenPassword
        title="Set new password"
        hint="Use 8 or more characters."
        success="Password updated"
        retry="/forgot-password"
        isNew
        action={authApi.resetPassword}
    />
);
