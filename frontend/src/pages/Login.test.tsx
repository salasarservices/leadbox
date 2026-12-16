import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { AuthProvider } from "../auth";
import Login from "./Login";

type Reply = { status: number; body: unknown };
function mockApi(routes: Record<string, Reply[]>) {
  const calls: { path: string; body?: string }[] = [];
  globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url).replace("/api", "");
    calls.push({ path, body: init?.body as string | undefined });
    const next = routes[path]?.shift() ?? { status: 404, body: { detail: "Not found." } };
    return new Response(JSON.stringify(next.body), { status: next.status, headers: { "Content-Type": "application/json" } });
  }) as typeof fetch;
  return calls;
}

function renderLogin() {
  return render(
    <MemoryRouter initialEntries={["/login"]}>
      <AuthProvider>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route path="/" element={<p>Home screen</p>} />
          <Route path="/enrol" element={<p>Enrol screen</p>} />
        </Routes>
      </AuthProvider>
    </MemoryRouter>,
  );
}
const fill = async (email = "asha@salasarservices.com", pw = "a-long-password-1!") => {
  const u = userEvent.setup();
  await u.type(await screen.findByLabelText("Email"), email);
  await u.type(screen.getByLabelText("Password"), pw);
  return u;
};

describe("Login", () => {
  it("signs in and goes to the home screen", async () => {
    mockApi({ "/auth/me": [{ status: 401, body: { detail: "Not signed in." } }], "/auth/login": [{ status: 200, body: { email: "asha@salasarservices.com", role: "manager", full_name: null } }] });
    renderLogin();
    const u = await fill();
    await u.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Home screen")).toBeInTheDocument();
  });

  it("shows one plain message for a wrong email or password", async () => {
    mockApi({ "/auth/me": [{ status: 401, body: { detail: "x" } }], "/auth/login": [{ status: 401, body: { detail: "Incorrect email or password." } }] });
    renderLogin();
    const u = await fill();
    await u.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Incorrect email or password.");
  });

  it("asks for the authenticator code, then sends it", async () => {
    const calls = mockApi({
      "/auth/me": [{ status: 401, body: { detail: "x" } }],
      "/auth/login": [{ status: 401, body: { detail: "Authenticator code required." } }, { status: 200, body: { email: "a@salasarservices.com", role: "admin", full_name: null } }],
    });
    renderLogin();
    const u = await fill();
    await u.click(screen.getByRole("button", { name: "Sign in" }));
    const code = await screen.findByLabelText(/6-digit code/);
    await u.type(code, "123456");
    await u.click(screen.getByRole("button", { name: "Verify and sign in" }));
    expect(await screen.findByText("Home screen")).toBeInTheDocument();
    const last = calls.filter((c) => c.path === "/auth/login").at(-1)!;
    expect(JSON.parse(last.body!).totp_code).toBe("123456");
  });

  it("sends admins without an authenticator to the set-up page", async () => {
    mockApi({ "/auth/me": [{ status: 401, body: { detail: "x" } }], "/auth/login": [{ status: 403, body: { detail: "Admins must enrol an authenticator app before signing in." } }] });
    renderLogin();
    const u = await fill();
    await u.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(screen.getByText("Enrol screen")).toBeInTheDocument());
  });
});
