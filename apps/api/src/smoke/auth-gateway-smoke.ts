import { createApp } from "../server/app.js";

const previousEnv = {
  AUTH_GATEWAY_PASSWORD: process.env.AUTH_GATEWAY_PASSWORD,
  AUTH_GATEWAY_SESSION_SECRET: process.env.AUTH_GATEWAY_SESSION_SECRET,
  AUTH_GATEWAY_USERNAME: process.env.AUTH_GATEWAY_USERNAME,
  AUTH_GATEWAY_USERS: process.env.AUTH_GATEWAY_USERS
};

async function main(): Promise<void> {
  try {
    delete process.env.AUTH_GATEWAY_PASSWORD;
    delete process.env.AUTH_GATEWAY_SESSION_SECRET;
    delete process.env.AUTH_GATEWAY_USERNAME;
    delete process.env.AUTH_GATEWAY_USERS;

    const openApp = createApp();
    const openConfig = await openApp.request("/api/config");
    expect(openConfig.status === 200, "gateway stays disabled when no password is configured");

    process.env.AUTH_GATEWAY_USERNAME = "team";
    process.env.AUTH_GATEWAY_PASSWORD = "correct horse battery staple";
    process.env.AUTH_GATEWAY_SESSION_SECRET = "test-session-secret-that-is-long-enough";

    const gatedApp = createApp();

    const health = await gatedApp.request("/api/health");
    expect(health.status === 200, "health check remains public for Coolify");

    const blockedApi = await gatedApp.request("/api/config");
    expect(blockedApi.status === 401, "API requests are blocked without a session");

    const blockedPage = await gatedApp.request("/");
    expect(blockedPage.status === 200, "page requests receive the login gateway");
    expect((await blockedPage.text()).includes("GPT Image Canvas"), "login gateway names the app");

    const rejectedLogin = await gatedApp.request("/auth/login", {
      body: new URLSearchParams({ password: "wrong", username: "team" }),
      method: "POST"
    });
    expect(rejectedLogin.status === 401, "wrong credentials are rejected");

    const acceptedLogin = await gatedApp.request("/auth/login", {
      body: new URLSearchParams({ password: "correct horse battery staple", username: "team" }),
      method: "POST"
    });
    expect(acceptedLogin.status === 303, "valid credentials redirect into the app");
    const cookie = acceptedLogin.headers.get("set-cookie");
    expect(cookie?.includes("gic_session="), "valid login sets the gateway session cookie");
    expect(cookie?.includes("HttpOnly"), "session cookie is HttpOnly");
    expect(cookie?.includes("SameSite=Lax"), "session cookie uses SameSite=Lax");

    const authedConfig = await gatedApp.request("/api/config", {
      headers: {
        cookie: cookie?.split(";", 1)[0] ?? ""
      }
    });
    expect(authedConfig.status === 200, "session cookie unlocks API requests");

    process.env.AUTH_GATEWAY_USERS = JSON.stringify({
      akash: "shared member password",
      sagar: "shared member password"
    });
    delete process.env.AUTH_GATEWAY_USERNAME;
    delete process.env.AUTH_GATEWAY_PASSWORD;

    const multiUserApp = createApp();
    const sagarLogin = await multiUserApp.request("/auth/login", {
      body: new URLSearchParams({ password: "shared member password", username: "sagar" }),
      method: "POST"
    });
    expect(sagarLogin.status === 303, "first configured user can log in");

    const akashLogin = await multiUserApp.request("/auth/login", {
      body: new URLSearchParams({ password: "shared member password", username: "akash" }),
      method: "POST"
    });
    expect(akashLogin.status === 303, "second configured user can log in");

    const unknownLogin = await multiUserApp.request("/auth/login", {
      body: new URLSearchParams({ password: "shared member password", username: "team" }),
      method: "POST"
    });
    expect(unknownLogin.status === 401, "unconfigured users are rejected");

    const logout = await gatedApp.request("/auth/logout", {
      headers: {
        cookie: cookie?.split(";", 1)[0] ?? ""
      },
      method: "POST"
    });
    expect(logout.status === 303, "logout redirects to the gateway");
    expect(logout.headers.get("set-cookie")?.includes("Max-Age=0"), "logout clears the session cookie");
  } finally {
    restoreEnv();
  }
}

function restoreEnv(): void {
  for (const [key, value] of Object.entries(previousEnv)) {
    if (value === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = value;
    }
  }
}

function expect(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(message);
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
