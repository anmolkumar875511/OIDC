import { getRouteApi, useNavigate } from '@tanstack/react-router';
import { Button } from '@/components/ui';
import { authApi } from '@/features/auth/api';
import { useSubmit } from '@/features/auth/useSubmit';

const route = getRouteApi('/dashboard');

export function DashboardPage() {
    const user = route.useLoaderData();
    const navigate = useNavigate();
    const logout = useSubmit(async () => {
        await authApi.logout();
        await navigate({ to: '/login' });
    });
    const details = [
        ['Name', [user.firstName, user.lastName].filter(Boolean).join(' ')],
        ['Email', user.email],
        ['Status', user.emailVerified ? 'Verified' : 'Not verified'],
    ];

    return (
        <div className="mx-auto grid max-w-2xl gap-10 px-6 py-8">
            <header className="flex items-center justify-between border-b border-line pb-4">
                <span className="font-bold text-brand">Template</span>
                <form onSubmit={logout.onSubmit}>
                    <Button disabled={logout.pending}>Log out</Button>
                </form>
            </header>
            {logout.error && (
                <p role="alert" className="text-danger">
                    {logout.error.message}
                </p>
            )}
            <h1 className="text-4xl font-bold tracking-tight">
                Hello, {user.firstName}
            </h1>
            <dl className="divide-y divide-line border-y border-line">
                {details.map(([label, value]) => (
                    <div
                        key={label}
                        className="flex flex-wrap justify-between gap-2 py-4"
                    >
                        <dt className="text-muted">{label}</dt>
                        <dd className="font-medium break-all">{value}</dd>
                    </div>
                ))}
            </dl>
        </div>
    );
}
