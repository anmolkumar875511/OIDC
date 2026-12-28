import {
    createRootRoute,
    createRoute,
    createRouter,
    Link,
    Outlet,
    redirect,
    useRouter,
} from '@tanstack/react-router';
import { Button } from '@/components/ui';
import { authApi } from '@/features/auth/api';
import {
    ForgotPasswordPage,
    ResendVerificationPage,
} from '@/features/auth/EmailRequestPage';
import { LoginPage } from '@/features/auth/LoginPage';
import { RegisterPage } from '@/features/auth/RegisterPage';
import {
    ResetPasswordPage,
    VerifyEmailPage,
} from '@/features/auth/TokenPasswordPage';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { hasSession } from '@/lib/session';

const rootRoute = createRootRoute({
    component: Outlet,
    notFoundComponent: () => (
        <p className="p-8">
            Page not found. <Link to="/">Go home</Link>
        </p>
    ),
});

const getParentRoute = () => rootRoute;

async function guestOnly() {
    if (await hasSession().catch(() => false))
        throw redirect({ to: '/dashboard' });
}

const routeTree = rootRoute.addChildren([
    createRoute({
        getParentRoute,
        path: '/',
        beforeLoad: () => {
            throw redirect({ to: '/dashboard' });
        },
    }),
    createRoute({
        getParentRoute,
        path: '/login',
        beforeLoad: guestOnly,
        component: LoginPage,
    }),
    createRoute({
        getParentRoute,
        path: '/register',
        beforeLoad: guestOnly,
        component: RegisterPage,
    }),
    createRoute({
        getParentRoute,
        path: '/forgot-password',
        component: ForgotPasswordPage,
    }),
    createRoute({
        getParentRoute,
        path: '/resend-verification',
        component: ResendVerificationPage,
    }),
    createRoute({
        getParentRoute,
        path: '/verify-email',
        component: VerifyEmailPage,
    }),
    createRoute({
        getParentRoute,
        path: '/reset-password',
        component: ResetPasswordPage,
    }),
    createRoute({
        getParentRoute,
        path: '/dashboard',
        beforeLoad: async () => {
            if (!(await hasSession())) throw redirect({ to: '/login' });
        },
        loader: () => authApi.me(),
        component: DashboardPage,
    }),
]);

function ErrorScreen({ error }: { error: Error }) {
    const router = useRouter();
    return (
        <div className="grid justify-items-start gap-4 p-8">
            <p>{error.message}</p>
            <Button onClick={() => router.invalidate()}>Try again</Button>
        </div>
    );
}

export const router = createRouter({
    routeTree,
    defaultErrorComponent: ErrorScreen,
    defaultPendingComponent: () => <p className="p-8 text-muted">Loading…</p>,
});

declare module '@tanstack/react-router' {
    interface Register {
        router: typeof router;
    }
}
