import { createHmac, timingSafeEqual } from "node:crypto";
import type { Context, Hono, MiddlewareHandler } from "hono";
import { deleteCookie, getCookie, setCookie } from "hono/cookie";
import { errorResponse } from "./http/errors.js";

const SESSION_COOKIE = "gic_session";
const DEFAULT_USERNAME = "team";
const DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 12;

interface GatewayCredential {
  password: string;
  username: string;
}

interface GatewayConfig {
  credentials: GatewayCredential[];
  sessionSecret: string;
  sessionTtlSeconds: number;
}

interface SessionPayload {
  exp: number;
  username: string;
}

export function registerAuthGatewayRoutes(app: Hono): void {
  app.get("/auth/login", (c) => loginPage(c));

  app.post("/auth/login", async (c) => {
    const config = getGatewayConfig();
    if (!config) {
      return c.redirect("/");
    }

    const form = await c.req.parseBody();
    const username = stringField(form.username);
    const password = stringField(form.password);
    const credential = findCredential(config.credentials, username, password);
    if (!credential) {
      return loginPage(c, "Access denied.", 401);
    }

    const now = Math.floor(Date.now() / 1000);
    setCookie(c, SESSION_COOKIE, signSession({ exp: now + config.sessionTtlSeconds, username: credential.username }, config.sessionSecret), {
      httpOnly: true,
      maxAge: config.sessionTtlSeconds,
      path: "/",
      sameSite: "Lax",
      secure: shouldUseSecureCookie(c)
    });

    return c.redirect("/", 303);
  });

  app.post("/auth/logout", (c) => {
    deleteCookie(c, SESSION_COOKIE, {
      path: "/",
      secure: shouldUseSecureCookie(c)
    });
    return c.redirect("/auth/login", 303);
  });
}

export function authGatewayMiddleware(): MiddlewareHandler {
  return async (c, next) => {
    const config = getGatewayConfig();
    if (!config || isPublicGatewayPath(c.req.path)) {
      return next();
    }

    const cookie = getCookie(c, SESSION_COOKIE);
    if (cookie && verifySession(cookie, config.sessionSecret)) {
      return next();
    }

    if (isApiRequest(c.req.path)) {
      return c.json(errorResponse("auth_required", "Authentication required."), 401);
    }

    return loginPage(c, undefined, 200);
  };
}

function getGatewayConfig(): GatewayConfig | null {
  const credentials = parseCredentials();
  if (credentials.length === 0) {
    return null;
  }

  const sessionSecret = process.env.AUTH_GATEWAY_SESSION_SECRET?.trim();
  if (!sessionSecret || sessionSecret.length < 24) {
    throw new Error("AUTH_GATEWAY_SESSION_SECRET must be at least 24 characters when auth gateway credentials are set.");
  }

  return {
    credentials,
    sessionSecret,
    sessionTtlSeconds: parseSessionTtl(process.env.AUTH_GATEWAY_SESSION_TTL_SECONDS)
  };
}

function parseCredentials(): GatewayCredential[] {
  const rawUsers = process.env.AUTH_GATEWAY_USERS?.trim();
  if (rawUsers) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawUsers);
    } catch {
      throw new Error("AUTH_GATEWAY_USERS must be a JSON object mapping usernames to passwords.");
    }

    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("AUTH_GATEWAY_USERS must be a JSON object mapping usernames to passwords.");
    }

    return Object.entries(parsed)
      .map(([username, password]) => ({
        password: typeof password === "string" ? password : "",
        username: username.trim()
      }))
      .filter((credential) => credential.username.length > 0 && credential.password.length > 0);
  }

  const password = process.env.AUTH_GATEWAY_PASSWORD?.trim();
  if (!password) {
    return [];
  }

  return [
    {
      password,
      username: process.env.AUTH_GATEWAY_USERNAME?.trim() || DEFAULT_USERNAME
    }
  ];
}

function parseSessionTtl(value: string | undefined): number {
  const parsed = Number.parseInt(value ?? "", 10);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : DEFAULT_SESSION_TTL_SECONDS;
}

function isPublicGatewayPath(path: string): boolean {
  return path === "/api/health" || path === "/auth/login" || path === "/auth/logout";
}

function isApiRequest(path: string): boolean {
  return path.startsWith("/api/");
}

function signSession(payload: SessionPayload, secret: string): string {
  const encodedPayload = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = createHmac("sha256", secret).update(encodedPayload).digest("base64url");
  return `${encodedPayload}.${signature}`;
}

function verifySession(value: string, secret: string): boolean {
  const [encodedPayload, signature] = value.split(".");
  if (!encodedPayload || !signature) {
    return false;
  }

  const expected = createHmac("sha256", secret).update(encodedPayload).digest("base64url");
  if (!constantTimeEquals(signature, expected)) {
    return false;
  }

  try {
    const payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8")) as Partial<SessionPayload>;
    return typeof payload.username === "string" && typeof payload.exp === "number" && payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function constantTimeEquals(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }
  return timingSafeEqual(leftBuffer, rightBuffer);
}

function findCredential(credentials: GatewayCredential[], username: string, password: string): GatewayCredential | null {
  for (const credential of credentials) {
    if (constantTimeEquals(username, credential.username) && constantTimeEquals(password, credential.password)) {
      return credential;
    }
  }
  return null;
}

function stringField(value: FormDataEntryValue | FormDataEntryValue[] | undefined): string {
  return typeof value === "string" ? value : "";
}

function shouldUseSecureCookie(c: Context): boolean {
  const configured = process.env.AUTH_GATEWAY_COOKIE_SECURE?.trim().toLowerCase();
  if (configured === "true") {
    return true;
  }
  if (configured === "false") {
    return false;
  }
  return c.req.header("x-forwarded-proto") === "https" || new URL(c.req.url).protocol === "https:";
}

function loginPage(_c: Context, error?: string, status = 200): Response {
  const html = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>GPT Image Canvas</title>
    <style>
      :root {
        color-scheme: light;
        --paper: #f7f0df;
        --panel: #fffaf0;
        --ink: #261f18;
        --muted: #726657;
        --line: #d8cab2;
        --copper: #a55c32;
        --danger: #9b2f2f;
      }
      * { box-sizing: border-box; }
      body {
        min-height: 100vh;
        margin: 0;
        display: grid;
        place-items: center;
        padding: 24px;
        background: var(--paper);
        color: var(--ink);
        font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      }
      main {
        width: min(100%, 420px);
        border: 1px solid var(--line);
        background: var(--panel);
        padding: 28px;
        box-shadow: 0 18px 50px rgba(38, 31, 24, 0.12);
      }
      p, h1 { margin: 0; }
      .kicker {
        color: var(--copper);
        font-size: 12px;
        font-weight: 800;
        letter-spacing: 0.08em;
        text-transform: uppercase;
      }
      h1 {
        margin-top: 10px;
        font-size: 30px;
        line-height: 1.08;
      }
      .deck {
        margin-top: 12px;
        color: var(--muted);
        font-size: 14px;
        line-height: 1.6;
      }
      form {
        display: grid;
        gap: 12px;
        margin-top: 24px;
      }
      label {
        display: grid;
        gap: 7px;
        color: var(--muted);
        font-size: 13px;
        font-weight: 700;
      }
      input, button {
        min-height: 44px;
        border-radius: 0;
        font: inherit;
      }
      input {
        width: 100%;
        border: 1px solid var(--line);
        background: #fffdf7;
        color: var(--ink);
        padding: 10px 12px;
      }
      input:focus {
        border-color: var(--copper);
        outline: 3px solid rgba(165, 92, 50, 0.18);
      }
      button {
        border: 1px solid #784223;
        background: var(--copper);
        color: #fffaf0;
        cursor: pointer;
        font-weight: 800;
      }
      .error {
        margin-top: 14px;
        color: var(--danger);
        font-size: 13px;
        font-weight: 700;
      }
    </style>
  </head>
  <body>
    <main>
      <p class="kicker">Private workspace</p>
      <h1>GPT Image Canvas</h1>
      <p class="deck">Sign in to use the shared image canvas.</p>
      ${error ? `<p class="error" role="alert">${escapeHtml(error)}</p>` : ""}
      <form method="post" action="/auth/login">
        <label>
          Username
          <input name="username" autocomplete="username" />
        </label>
        <label>
          Password
          <input name="password" type="password" autocomplete="current-password" autofocus />
        </label>
        <button type="submit">Unlock canvas</button>
      </form>
    </main>
  </body>
</html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8"
    },
    status
  });
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/gu, (char) => {
    switch (char) {
      case "&":
        return "&amp;";
      case "<":
        return "&lt;";
      case ">":
        return "&gt;";
      case "\"":
        return "&quot;";
      default:
        return "&#39;";
    }
  });
}
