// Carries a password from the sign-in page to the authenticator set-up page. It lives only in memory (never in the
// address, browser history or storage) and is wiped the moment it is read.
let pending: { email: string; password: string } | null = null;
export const stash = (email: string, password: string) => { pending = { email, password }; };
export const take = () => { const p = pending; pending = null; return p; };
