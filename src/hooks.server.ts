import { building } from '$app/environment';
import type { Handle } from '@sveltejs/kit';
import { revalidateAuthSession } from '$lib/server/auth';
import { runInitialWarmup, scheduleRecurringRefresh } from '$lib/server/cacheWarmup';

// Runs once when the server process starts (not during `vite build`).
// Cache warmup is intentionally fire-and-forget here: it must not block
// the server from accepting requests (and failing the Docker healthcheck)
// while it works through every user/period combination.
export async function init() {
    if (building) return;

    runInitialWarmup().catch((e) => console.error('[cache-warmup] Unhandled error during initial warmup:', e));
    scheduleRecurringRefresh();
}

const SECURITY_HEADERS: Record<string, string> = {
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "frame-ancestors 'none'; base-uri 'self'; object-src 'none'",
    'Referrer-Policy': 'strict-origin-when-cross-origin',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};

export const handle: Handle = async ({ event, resolve }) => {
    await revalidateAuthSession(event.cookies);
    const response = await resolve(event);
    try {
        for (const [name, value] of Object.entries(SECURITY_HEADERS)) {
            if (!response.headers.has(name)) response.headers.set(name, value);
        }
        if (event.url.protocol === 'https:' && !response.headers.has('Strict-Transport-Security')) {
            response.headers.set('Strict-Transport-Security', 'max-age=31536000');
        }
    } catch {
        // a response passed straight through from fetch() has immutable headers
    }
    return response;
};
