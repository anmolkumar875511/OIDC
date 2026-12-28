import { Link } from '@tanstack/react-router';
import { AuthLayout } from '@/components/AuthLayout';
import { Field, Form } from '@/components/ui';
import { authApi } from './api';
import { useSubmit } from './useSubmit';

type Props = {
    title: string;
    hint: string;
    action: (email: string) => Promise<unknown>;
};

function EmailRequest({ title, hint, action }: Props) {
    const form = useSubmit(({ email }) => action(email));
    const footer = <Link to="/login">Back to log in</Link>;

    if (form.done)
        return (
            <AuthLayout
                title="Check your email"
                hint="If the account is eligible, a link is on its way."
                footer={footer}
            />
        );

    return (
        <AuthLayout title={title} hint={hint} footer={footer}>
            <Form {...form} submitLabel="Send link">
                <Field
                    label="Email"
                    name="email"
                    type="email"
                    autoComplete="email"
                />
            </Form>
        </AuthLayout>
    );
}

export const ForgotPasswordPage = () => (
    <EmailRequest
        title="Forgot password"
        hint="We will email you a reset link. It works for 15 minutes."
        action={authApi.forgotPassword}
    />
);

export const ResendVerificationPage = () => (
    <EmailRequest
        title="Verify your email"
        hint="We will send a new link. It works for 24 hours."
        action={authApi.resendVerification}
    />
);
