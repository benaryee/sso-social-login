import { cookies } from "next/headers";
import { NextRequest } from "next/server";

const GITHUB_CLIENT_ID = process.env.GITHUB_CLIENT_ID as string;
const GITHUB_CLIENT_SECRET = process.env.GITHUB_CLIENT_SECRET as string;
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || "sid";
const ACCOUNT_BASE = process.env.ACCOUNT_SERVICE_BASE_URL as string | undefined;

export async function GET(req: NextRequest) {
  const { searchParams, origin } = new URL(req.url);
  const code = searchParams.get("code");
  const state = searchParams.get("state");
  if (!code || !state) {
    return new Response("Missing code/state", { status: 400 });
  }

  const cookieStore = await cookies();
  const expectedState = cookieStore.get("github_oauth_state")?.value;
  if (!expectedState || state !== expectedState) {
    return new Response("Invalid state", { status: 400 });
  }

  try {
    // Exchange code at GitHub
    const tokenResp = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({
        client_id: GITHUB_CLIENT_ID,
        client_secret: GITHUB_CLIENT_SECRET,
        code,
        redirect_uri: `${origin}/auth/callback/github`,
      }),
    });
    const tokenJson = await tokenResp.json();
    if (!tokenResp.ok || !tokenJson.access_token) {
      console.error("GitHub token exchange failed", tokenJson);
      return new Response("GitHub token exchange failed", { status: 400 });
    }

    // Optionally exchange with account-service to mint app tokens
    let appAccessToken: string | undefined;
    let appRefreshToken: string | undefined;
    let appExpiresIn: number | undefined;

    if (ACCOUNT_BASE) {
      try {
        const appResp = await fetch(`${ACCOUNT_BASE}/auth/github/callback`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ accessToken: tokenJson.access_token }),
        });
        const appJson = await appResp.json().catch(() => ({}));
        if (appResp.ok) {
          appAccessToken = appJson.accessToken;
          appRefreshToken = appJson.refreshToken;
          appExpiresIn = appJson.expiresIn;
        } else {
          console.error("Account-service GitHub exchange failed", appJson);
        }
      } catch (err) {
        console.error("Account-service GitHub exchange error", err);
      }
    }

    const accessToken = appAccessToken || tokenJson.access_token;
    const expiresIn = appExpiresIn || 3600;

    // Set cookies (GitHub doesn't return refresh tokens for OAuth apps)
    cookieStore.set({
      name: SESSION_COOKIE_NAME,
      value: accessToken,
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: Number(expiresIn),
    });

    // Cleanup state cookie
    cookieStore.set({ name: "github_oauth_state", value: "", path: "/", maxAge: 0 });

    return Response.redirect(new URL("/", req.url), 302);
  } catch (e) {
    console.error("GitHub callback error", e);
    return new Response("Callback failed", { status: 500 });
  }
}