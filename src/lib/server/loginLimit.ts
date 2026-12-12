// Failed-login throttling. Failures are counted per address + username, per
// address (guessing across many usernames) and per username across all
// addresses (guessing one account from many addresses). An IPv6 client usually
// controls a whole /64, so IPv6 addresses are counted per /64.
const WINDOW_MS = 15 * 60 * 1000;
const MAX_PER_USER = 10;
const MAX_PER_ADDRESS = 50;
const MAX_PER_USERNAME = 30;
// Bounds memory if someone floods the endpoint with made-up usernames.
const MAX_ENTRIES = 20000;

const attempts = new Map<string, { count: number; resetAt: number }>();

function prune(now: number) {
    for (const [key, entry] of attempts) {
        if (now >= entry.resetAt) attempts.delete(key);
    }
}

// Expired entries are cleared on a timer, not on every request.
setInterval(() => prune(Date.now()), 60 * 1000).unref?.();

function peek(key: string, now: number): number {
    const entry = attempts.get(key);
    return entry && now < entry.resetAt ? entry.count : 0;
}

function current(key: string, now: number) {
    let entry = attempts.get(key);
    if (!entry || now >= entry.resetAt) {
        if (!entry && attempts.size >= MAX_ENTRIES) {
            prune(now);
            // Still full: drop the oldest entries (Map keeps insertion order).
            const excess = attempts.size - MAX_ENTRIES + 1;
            let i = 0;
            for (const k of attempts.keys()) {
                if (i++ >= excess) break;
                attempts.delete(k);
            }
        }
        entry = { count: 0, resetAt: now + WINDOW_MS };
        attempts.set(key, entry);
    }
    return entry;
}

/** IPv6 addresses are reduced to their /64 prefix; IPv4 is kept as is. */
export function addressBucket(address: string): string {
    const addr = address.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
    if (!addr.includes(':')) return addr;
    if (/^::ffff:\d+\.\d+\.\d+\.\d+$/.test(addr)) return addr.slice(7);
    const [head, tail = ''] = addr.split('::');
    const left = head ? head.split(':') : [];
    const right = tail ? tail.split(':') : [];
    const groups = addr.includes('::')
        ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right]
        : left;
    return groups.slice(0, 4).map((g) => g.replace(/^0+(?=.)/, '')).join(':') + '::/64';
}

/**
 * Reserve an attempt before the password is checked, so parallel requests can't
 * slip past the limit. Returns null if blocked; otherwise a handle to call
 * when the attempt turns out not to be a failed password.
 */
export function reserveLoginAttempt(rawAddress: string, username: string) {
    const now = Date.now();
    const address = addressBucket(rawAddress);
    const name = username.toLowerCase();

    const addressKey = JSON.stringify([address]);
    const nameKey = JSON.stringify(['user', name]);
    const userKey = JSON.stringify([address, name]);

    // Check before creating anything, so a blocked client can't grow the map.
    if (peek(addressKey, now) >= MAX_PER_ADDRESS || peek(nameKey, now) >= MAX_PER_USERNAME
        || peek(userKey, now) >= MAX_PER_USER) {
        return null;
    }

    const byAddress = current(addressKey, now);
    const byName = current(nameKey, now);
    const byUser = current(userKey, now);
    byAddress.count++;
    byName.count++;
    byUser.count++;

    return {
        succeeded() {
            attempts.delete(userKey);
            byAddress.count = Math.max(0, byAddress.count - 1);
            byName.count = Math.max(0, byName.count - 1);
        },
        // Emby was unreachable: this says nothing about the password
        release() {
            byUser.count = Math.max(0, byUser.count - 1);
            byAddress.count = Math.max(0, byAddress.count - 1);
            byName.count = Math.max(0, byName.count - 1);
        }
    };
}
