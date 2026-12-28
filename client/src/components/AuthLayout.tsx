import type { ReactNode } from 'react';

type Props = {
    title: string;
    hint?: string;
    footer?: ReactNode;
    children?: ReactNode;
};

export const AuthLayout = ({ title, hint, footer, children }: Props) => (
    <div className="grid min-h-dvh grid-rows-[auto_1fr] lg:grid-cols-[2fr_3fr] lg:grid-rows-1">
        <aside className="flex flex-col justify-between bg-brand p-6 text-white lg:p-12">
            <span className="font-bold">Template</span>
            <p className="hidden text-5xl leading-tight font-bold tracking-tight lg:block">
                Your account, kept safe.
            </p>
        </aside>
        <main className="grid place-items-center px-6 py-12">
            <div className="grid w-full max-w-sm gap-6">
                <header className="grid gap-2">
                    <h1 className="text-3xl font-bold tracking-tight">
                        {title}
                    </h1>
                    {hint && <p className="text-muted">{hint}</p>}
                </header>
                {children}
                {footer && (
                    <footer className="text-sm text-muted">{footer}</footer>
                )}
            </div>
        </main>
    </div>
);
