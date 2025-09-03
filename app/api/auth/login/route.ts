import { cookies } from "next/headers";
import type { NextRequest } from "next/server";

const ACCOUNT_BASE = process.env.ACCOUNT_SERVICE_BASE_URL as string; // e.g., http://localhost:8080
const SESSION_COOKIE_NAME = process.env.SESSION_COOKIE_NAME || "sid";

export async function POST(req: NextRequest) {
  try {
    const { email, password } = await req.json();
    if (!email || !password) {
      return new Response(JSON.stringify({ message: "email and password are required" }), { status: 400 });
    }

    const resp = await fetch(`${ACCOUNT_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });

    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      return new Response(JSON.stringify({ message: data?.message || "Invalid credentials" }), { status: resp.status || 401 });
    }

    const { accessToken, refreshToken, expiresIn } = data; // adjust to your API
    const store = await cookies();

    if (accessToken) {
      store.set({
        name: SESSION_COOKIE_NAME,
        value: accessToken,
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        path: "/",
        maxAge: typeof expiresIn === "number" ? expiresIn : 3600,
      });
    }

    if (refreshToken) {
      store.set({
        name: `${SESSION_COOKIE_NAME}.rt`,
        value: refreshToken,
        httpOnly: true,
        sameSite: "lax",
        secure: process.env.NODE_ENV === "production",
        path: "/",
        maxAge: 60 * 60 * 24 * 30,
      });
    }

    return new Response(JSON.stringify({ ok: true }), { status: 200 });
  } catch {
    return new Response(JSON.stringify({ message: "Login failed" }), { status: 500 });
  }
}