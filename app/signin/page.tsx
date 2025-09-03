"use client";

import { useMemo, useState } from "react";
import Link from "next/link";

async function loginWithAccountService(email: string, password: string) {
  const resp = await fetch("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({}));
    throw new Error(data?.message || "Login failed");
  }
}

const GoogleIcon = () => (
  <svg aria-hidden="true" viewBox="0 0 24 24" className="h-5 w-5" fill="none">
    <path d="M12 4.5c1.93 0 3.68.67 5.06 1.99l-2.05 2.05C14.2 7.94 13.17 7.5 12 7.5A4.5 4.5 0 0 0 7.86 10.3l-2.2-1.7A7.5 7.5 0 0 1 12 4.5Z" fill="#EA4335"/>
    <path d="M4.8 8.6 7 10.3A4.5 4.5 0 0 0 7.5 12c0 .5.08.97.22 1.42l-2.2 1.7A7.5 7.5 0 0 1 4.5 12c0-1.2.28-2.33.8-3.4Z" fill="#FBBC04"/>
    <path d="M12 19.5a7.5 7.5 0 0 1-6.5-3.88l2.22-1.7A4.5 4.5 0 0 0 12 16.5c1.13 0 2.17-.38 2.98-1.02l2.15 2.07A7.48 7.48 0 0 1 12 19.5Z" fill="#34A853"/>
    <path d="M21 12c0-.5-.05-.98-.14-1.44H12v3h5.07c-.23 1.05-.86 1.94-1.83 2.58l2.16 2.07C19.43 16.86 21 14.64 21 12Z" fill="#4285F4"/>
  </svg>
);

// PKCE helpers for Google
async function sha256(input: string) {
  const data = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}
function b64url(bytes: Uint8Array) {
  let str = btoa(String.fromCharCode(...bytes));
  return str.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
async function createPkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = b64url(await sha256(verifier));
  return { verifier, challenge };
}

export default function SignInPage() {
  const { googleClientId, googleRedirectUri, githubClientId, githubRedirectUri } = useMemo(() => {
    const origin = typeof window !== "undefined" ? window.location.origin : "";
    return {
      googleClientId: process.env.NEXT_PUBLIC_GOOGLE_CLIENT_ID || "",
      googleRedirectUri: process.env.NEXT_PUBLIC_GOOGLE_REDIRECT_URI || (origin ? `${origin}/auth/callback/google` : ""),
      githubClientId: process.env.NEXT_PUBLIC_GITHUB_CLIENT_ID || "",
      githubRedirectUri: process.env.NEXT_PUBLIC_GITHUB_REDIRECT_URI || (origin ? `${origin}/auth/callback/github` : ""),
    };
  }, []);

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await loginWithAccountService(email, password);
      window.location.href = "/"; // or your dashboard
    } catch (err: any) {
      setError(err?.message || "Login failed");
    } finally {
      setLoading(false);
    }
  };

  const goWithGoogle = async () => {
    const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
    const { verifier, challenge } = await createPkce();

    // Store verifier/state server-readable for the callback exchange
    document.cookie = `google_pkce_verifier=${verifier}; Path=/; SameSite=Lax${process.env.NODE_ENV === "production" ? "; Secure" : ""}`;
    document.cookie = `google_oauth_state=${state}; Path=/; SameSite=Lax${process.env.NODE_ENV === "production" ? "; Secure" : ""}`;

    const url = new URL("https://accounts.google.com/o/oauth2/v2/auth");
    url.searchParams.set("client_id", googleClientId);
    url.searchParams.set("redirect_uri", googleRedirectUri);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("scope", "openid email profile");
    url.searchParams.set("state", state);
    url.searchParams.set("code_challenge", challenge);
    url.searchParams.set("code_challenge_method", "S256");
    url.searchParams.set("prompt", "consent");
    url.searchParams.set("access_type", "offline");
    window.location.href = url.toString();
  };

  const goWithGithub = async () => {
    const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
    document.cookie = `github_oauth_state=${state}; Path=/; SameSite=Lax${process.env.NODE_ENV === "production" ? "; Secure" : ""}`;

    const url = new URL("https://github.com/login/oauth/authorize");
    url.searchParams.set("client_id", githubClientId);
    url.searchParams.set("redirect_uri", githubRedirectUri);
    url.searchParams.set("scope", "read:user user:email");
    url.searchParams.set("state", state);
    window.location.href = url.toString();
  };

  return (
    <div className="min-h-dvh flex items-center justify-center p-6">
      <div className="w-full max-w-md rounded-2xl border border-black/10 dark:border-white/10 bg-background/60 backdrop-blur shadow-xl p-8">
        <div className="mb-6 text-center">
          <h1 className="text-2xl font-semibold tracking-tight">Sign in to your account</h1>
          <p className="mt-1 text-sm text-foreground/70">Welcome back.</p>
        </div>

        {/* Basic sign-in via account-service */}
        <form onSubmit={onSubmit} className="space-y-4">
          <div>
            <label htmlFor="email" className="block text-sm font-medium mb-1">Email</label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              className="w-full rounded-xl border border-black/10 dark:border-white/15 bg-background px-3.5 py-2.5 outline-none focus:ring-2 focus:ring-foreground/20"
            />
          </div>
          <div>
            <label htmlFor="password" className="block text-sm font-medium mb-1">Password</label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              className="w-full rounded-xl border border-black/10 dark:border-white/15 bg-background px-3.5 py-2.5 outline-none focus:ring-2 focus:ring-foreground/20"
            />
          </div>
          {error ? <p className="text-sm text-red-500">{error}</p> : null}
          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-xl bg-foreground text-background py-2.5 font-medium transition-opacity hover:opacity-90 disabled:opacity-60"
          >
            {loading ? "Signing in..." : "Sign in"}
          </button>
        </form>

        <div className="my-6 flex items-center gap-3">
          <div className="h-px flex-1 bg-black/10 dark:bg-white/15" />
          <span className="text-xs text-foreground/60">or continue with</span>
          <div className="h-px flex-1 bg-black/10 dark:bg-white/15" />
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={goWithGoogle}
            disabled={!googleClientId}
            className="flex items-center justify-center gap-2 rounded-xl border border-black/10 dark:border-white/15 bg-background py-2.5 text-sm font-medium hover:bg-black/[.04] dark:hover:bg-white/[.06] disabled:opacity-60"
            aria-label="Continue with Google"
            title={!googleClientId ? "Google sign-in not configured" : "Continue with Google"}
         >
            <GoogleIcon />
            <span>Google</span>
          </button>
          <button
            type="button"
            onClick={goWithGithub}
            className="flex items-center justify-center gap-2 rounded-xl border border-black/10 dark:border-white/15 bg-background py-2.5 text-sm font-medium hover:bg-black/[.04] dark:hover:bg-white/[.06]"
            aria-label="Continue with GitHub"
          >
            {/* Simple GitHub mark */}
            <svg aria-hidden="true" viewBox="0 0 24 24" className="h-5 w-5" fill="currentColor"><path fillRule="evenodd" clipRule="evenodd" d="M12 .5a11.5 11.5 0 0 0-3.64 22.42c.58.11.79-.25.79-.56v-2c-3.22.7-3.9-1.38-3.9-1.38-.53-1.35-1.3-1.71-1.3-1.71-1.06-.72.08-.7.08-.7 1.17.08 1.78 1.2 1.78 1.2 1.04 1.78 2.72 1.26 3.38.96.11-.76.41-1.26.74-1.55-2.57-.29-5.28-1.29-5.28-5.74 0-1.27.45-2.31 1.2-3.13-.12-.3-.52-1.53.11-3.18 0 0 .98-.31 3.2 1.19a11.07 11.07 0 0 1 5.82 0c2.22-1.5 3.2-1.19 3.2-1.19.63 1.65.23 2.88.11 3.18.75.82 1.2 1.86 1.2 3.13 0 4.46-2.71 5.45-5.29 5.74.42.36.8 1.08.8 2.18v3.24c0 .32.21.69.8.57A11.5 11.5 0 0 0 12 .5Z"/></svg>
            <span>GitHub</span>
          </button>
        </div>

        <p className="mt-6 text-center text-sm text-foreground/70">
          Don&apos;t have an account?{" "}
          <Link href="/signup" className="underline underline-offset-4 hover:opacity-80">Create one</Link>
        </p>
      </div>
    </div>
  );
}