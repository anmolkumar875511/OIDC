import { Link } from '@tanstack/react-router';
import { AuthLayout } from '@/components/AuthLayout';
import { Field, Form } from '@/components/ui';
import { authApi } from './api';
import { useSubmit } from './useSubmit';

export function RegisterPage() {
    const form = useSubmit(({ firstName, lastName, email, password }) =>
        authApi.register({
            firstName,
            lastName: lastName || undefined,
            email,
            password,
        })
    );

    if (form.done)
        return (
            <AuthLayout
                title="Check your email"
                hint="Open the link we sent to verify your account."
                footer={<Link to="/resend-verification">Send it again</Link>}
            />
        );

    return (
        <AuthLayout
            title="Create account"
            footer={
                <>
                    Have an account? <Link to="/login">Log in</Link>
                </>
            }
        >
            <Form {...form} submitLabel="Create account">
                <div className="grid grid-cols-2 gap-3">
                    <Field
                        label="First name"
                        name="firstName"
                        minLength={2}
                        maxLength={50}
                        autoComplete="given-name"
                    />
                    <Field
                        label="Last name"
                        name="lastName"
                        maxLength={50}
                        required={false}
                        autoComplete="family-name"
                    />
                </div>
                <Field
                    label="Email"
                    name="email"
                    type="email"
                    autoComplete="email"
                />
                <Field
                    label="Password (8 or more characters)"
                    name="password"
                    type="password"
                    minLength={8}
                    maxLength={132}
                    autoComplete="new-password"
                />
            </Form>
        </AuthLayout>
    );
}
