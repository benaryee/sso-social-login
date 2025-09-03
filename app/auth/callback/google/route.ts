import { cookies } from "next/headers";
import { NextRequest } from "next/server";

// Env vars
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID as string; // confidential server-side client id
const GOOGLE_CLIENT_SECRET = process.env.GOOGLE_CLIENT_SECRET as string; // confidential
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || "sid";
const ACCOUNT_BASE = process.env.ACCOUNT_SERVICE_BASE_URL as string | undefined; // optional: to exchange Google tokens for app tokens

export async function GET(req: NextRequest) {
  const { searchParams, origin } = new URL(req.url);
  const code = searchParams.get("code");
  const state = searchParams.get("state");

  if (!code || !state) {
    return new Response("Missing code/state", { status: 400 });
  }

  const cookieStore = await cookies();
  const expectedState = cookieStore.get("google_oauth_state")?.value;
  const verifier = cookieStore.get("google_pkce_verifier")?.value;

  if (!expectedState || state !== expectedState) {
    return new Response("Invalid state", { status: 400 });
  }
  if (!verifier) {
    return new Response("Missing PKCE verifier", { status: 400 });
  }

  try {
    // Exchange code for tokens at Google
    const tokenResp = await fetch("https://oauth2.googleapis.com/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        client_id: GOOGLE_CLIENT_ID,
        client_secret: GOOGLE_CLIENT_SECRET,
        code,
        code_verifier: verifier,
        redirect_uri: `${origin}/auth/callback/google`,
      }),
    });

    const tokenJson = await tokenResp.json();
    if (!tokenResp.ok) {
      console.error("Google token error", tokenJson);
      return new Response("Google token exchange failed", { status: 400 });
    }
// Option B (recommended): Exchange Google token with your account-service for app tokens

    let appAccessToken: string | undefined;
    let appRefreshToken: string | undefined;
    let appExpiresIn: number | undefined;

    if (ACCOUNT_BASE) {
        console.log(
            JSON.stringify({
            idToken: tokenJson.id_token,
            accessToken: tokenJson.access_token,
        })
        )
         console.log(`${ACCOUNT_BASE}/accounts/auth/google/callback`)

      try {
        const appResp = await fetch(`${ACCOUNT_BASE}/api/v1/accounts/auth/google/callback`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            idToken: tokenJson.id_token,
            accessToken: tokenJson.access_token,
          }),
        });
        const appJson = await appResp.json().catch(() => ({}));
        if (appResp.ok) {
          appAccessToken = appJson.accessToken;
          appRefreshToken = appJson.refreshToken;
          appExpiresIn = appJson.expiresIn;
        } else {
          console.error("Account-service exchange failed", appJson);
        }
      } catch (err) {
        console.error("Account-service exchange error", err);
      }
    }

    // Prefer app tokens; fallback to Google access_token (temporary)
    const accessToken = appAccessToken || tokenJson.access_token;
    const refreshToken = appRefreshToken || tokenJson.refresh_token;
    const expiresIn = appExpiresIn || tokenJson.expires_in || 3600;

    // Set cookies
    cookieStore.set({
      name: SESSION_COOKIE_NAME,
      value: accessToken,
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      path: "/",
      maxAge: Number(expiresIn),
    });
    if (refreshToken) {
      cookieStore.set({
        name: `${SESSION_COOKIE_NAME}.rt`,
        value: refreshToken,
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        path: "/",
        maxAge: 60 * 60 * 24 * 30,
      });
    }

    // Cleanup temporary cookies
    cookieStore.set({ name: "google_oauth_state", value: "", path: "/", maxAge: 0 });
    cookieStore.set({ name: "google_pkce_verifier", value: "", path: "/", maxAge: 0 });

    return Response.redirect(new URL("/", req.url), 302);
  } catch (e) {
    console.error("Google callback error", e);
    return new Response("Callback failed", { status: 500 });
  }
}