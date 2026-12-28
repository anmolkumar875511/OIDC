import { useState, type FormEvent } from 'react';
import { ApiError } from '@/lib/api';

export function useSubmit(
    action: (values: Record<string, string>) => Promise<unknown>
) {
    const [pending, setPending] = useState(false);
    const [done, setDone] = useState(false);
    const [error, setError] = useState<ApiError | null>(null);

    async function onSubmit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault();
        const values = Object.fromEntries(
            new FormData(event.currentTarget)
        ) as Record<string, string>;
        setPending(true);
        setError(null);
        try {
            await action(values);
            setDone(true);
        } catch (err) {
            setError(
                err instanceof ApiError
                    ? err
                    : new ApiError(0, 'UNKNOWN', 'Something went wrong')
            );
        } finally {
            setPending(false);
        }
    }
    return { onSubmit, pending, done, error };
}
