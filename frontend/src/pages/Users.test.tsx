import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "../auth";
import Users, { stateOf, type UserRow } from "./Users";

const u = (over: Partial<UserRow>): UserRow => ({ id: "u1", email: "riya@salasarservices.com", full_name: "Riya M.", role: "manager", is_active: true,
  totp_enabled: false, has_password: true, locked: false, created_at: "2026-12-01T05:00:00Z", created_by: "aritra@salasarservices.com", ...over });

describe("stateOf", () => {
  it("names the most urgent state first", () => {
    expect(stateOf(u({})).label).toBe("Active");
    expect(stateOf(u({ has_password: false })).label).toBe("Invitation pending");
    expect(stateOf(u({ role: "admin" })).label).toBe("Authenticator needed");
    expect(stateOf(u({ locked: true, has_password: false })).label).toBe("Locked");
    expect(stateOf(u({ is_active: false, locked: true })).label).toBe("Deactivated");
  });
});

const me = u({ id: "me", email: "aritra@salasarservices.com", full_name: "Aritra S", role: "admin", totp_enabled: true });
function mockApi() {
  const calls: { path: string; method?: string; body?: string }[] = [];
  globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url).replace("/api", ""); calls.push({ path, method: init?.method, body: init?.body as string });
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (path === "/auth/me") return json({ email: me.email, role: "admin", full_name: me.full_name });
    if (path === "/users" && init?.method === "POST") {
      const b = JSON.parse(init.body as string);
      return json({ user: u({ id: "n1", email: b.email, role: b.role, has_password: false }), invite_token: "tok", invite_url: "http://localhost/accept-invite?token=tok", invite_expires_at: "2026-12-17T10:00:00Z" }, 201);
    }
    if (path === "/users") return json([me, u({}), u({ id: "u2", email: "old@salasarservices.com", full_name: null, is_active: false })]);
    if (path === "/users/u1" && init?.method === "PATCH") return json(u({ is_active: false }));
    return json({ detail: "Not found." }, 404);
  }) as typeof fetch;
  return calls;
}
const renderUsers = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter><AuthProvider><Users /></AuthProvider></MemoryRouter></QueryClientProvider>);

describe("Users", () => {
  it("lists people with their state", async () => {
    mockApi(); renderUsers();
    expect(await screen.findByText("Riya M.")).toBeInTheDocument();
    expect(screen.getByText("(you)")).toBeInTheDocument();
    expect(screen.getByText("Deactivated")).toBeInTheDocument();
  });

  it("refuses an outside email, then shows the one-time link", async () => {
    const calls = mockApi(); renderUsers();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "+ Invite colleague" }));
    const dlg = screen.getByRole("dialog");
    await user.type(within(dlg).getByLabelText("Work email"), "someone@gmail.com");
    await user.click(within(dlg).getByRole("button", { name: "Create invitation" }));
    expect(within(dlg).getByRole("alert")).toHaveTextContent("@salasarservices.com");
    expect(calls.some((c) => c.method === "POST")).toBe(false);
    await user.clear(within(dlg).getByLabelText("Work email"));
    await user.type(within(dlg).getByLabelText("Work email"), "Neha@SalasarServices.com");
    await user.selectOptions(within(dlg).getByLabelText("Role"), "manager");
    await user.click(within(dlg).getByRole("button", { name: "Create invitation" }));
    expect(await within(dlg).findByLabelText("One-time link")).toHaveValue("http://localhost/accept-invite?token=tok");
    expect(JSON.parse(calls.find((c) => c.method === "POST")!.body!)).toMatchObject({ email: "neha@salasarservices.com", role: "manager" });
  });

  it("asks before deactivating, then sends it", async () => {
    const calls = mockApi(); renderUsers();
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Manage riya@salasarservices.com" }));
    const dlg = screen.getByRole("dialog");
    await user.click(within(dlg).getByRole("button", { name: "Deactivate" }));
    expect(calls.some((c) => c.method === "PATCH")).toBe(false);
    await user.click(within(dlg).getByRole("button", { name: "Yes, deactivate" }));
    expect(await within(dlg).findByText(/deactivated and signed out/)).toBeInTheDocument();
    expect(JSON.parse(calls.find((c) => c.method === "PATCH")!.body!)).toEqual({ is_active: false });
  });

  it("does not let you change your own role or deactivate yourself", async () => {
    mockApi(); renderUsers();
    await userEvent.setup().click(await screen.findByRole("button", { name: "Manage aritra@salasarservices.com" }));
    const dlg = screen.getByRole("dialog");
    expect(within(dlg).getByLabelText("Role")).toBeDisabled();
    expect(within(dlg).queryByRole("button", { name: "Deactivate" })).toBeNull();
    expect(within(dlg).queryByRole("button", { name: "Reset authenticator" })).toBeNull();
  });
});
