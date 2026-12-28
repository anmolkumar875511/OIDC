import type { ComponentProps, ReactNode } from 'react';
import type { useSubmit } from '@/features/auth/useSubmit';

type FieldProps = ComponentProps<'input'> & { label: string; name: string };
type FormProps = Omit<ReturnType<typeof useSubmit>, 'done'> & {
    submitLabel: string;
    children: ReactNode;
};

export const Field = ({ label, ...props }: FieldProps) => (
    <label className="grid gap-1.5 text-sm font-medium">
        {label}
        <input
            required
            {...props}
            className="h-11 rounded-md border border-line bg-transparent px-3 text-base font-normal focus:border-brand focus:outline-2 focus:outline-brand"
        />
    </label>
);

export const Button = (props: ComponentProps<'button'>) => (
    <button
        {...props}
        className="h-11 rounded-md bg-brand px-5 font-medium text-white hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand disabled:opacity-60"
    />
);

export const Form = ({
    onSubmit,
    pending,
    error,
    submitLabel,
    children,
}: FormProps) => (
    <form onSubmit={onSubmit} className="grid gap-4">
        {children}
        {error && (
            <div role="alert" className="text-sm text-danger">
                <p>{error.message}</p>
                {Object.entries(error.fields).map(([field, messages]) => (
                    <p key={field}>
                        {field}: {messages.join(', ')}
                    </p>
                ))}
            </div>
        )}
        <Button disabled={pending}>
            {pending ? 'Please wait…' : submitLabel}
        </Button>
    </form>
);
