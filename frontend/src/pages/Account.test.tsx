import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { api } from "../api";
import { AuthProvider } from "../auth";
import Account, { checks } from "./Account";

const NEW = "Harbour-Lantern-Quiet-72";
function mockApi(changeStatus = 200) {
  const calls: { path: string; body?: string }[] = [];
  globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url).replace("/api", ""); calls.push({ path, body: init?.body as string });
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (path === "/auth/me") return json({ email: "riya.m@salasarservices.com", role: "manager", full_name: "Riya M.", totp_enabled: false, password_changed_at: "2026-12-01T05:00:00+00:00" });
    if (path === "/auth/change-password") return changeStatus === 200 ? json({ ok: true, signed_out: true }) : json({ detail: "Your current password is not correct." }, changeStatus);
    return json({});
  }) as typeof fetch;
  return calls;
}
const LoginStub = () => <p>{(useLocation().state as { notice: string }).notice}</p>;
const renderAccount = () => render(
  <QueryClientProvider client={new QueryClient()}><MemoryRouter initialEntries={["/account"]}><AuthProvider>
    <Routes><Route path="/account" element={<Account />} /><Route path="/login" element={<LoginStub />} /></Routes>
  </AuthProvider></MemoryRouter></QueryClientProvider>);

describe("checks", () => {
  it("mirrors the server's password rules", () => {
    expect(checks("short", "a@x.com", "").map((c) => c.met)).toEqual([false, false, true, true]);
    expect(checks(NEW, "a@x.com", "").every((c) => c.met)).toBe(true);
    expect(checks("Riya.m-Lantern-72", "riya.m@x.com", "")[2].met).toBe(false);
    expect(checks(NEW, "a@x.com", NEW)[3].met).toBe(false);
  });
});

describe("Account", () => {
  it("changes the password, then signs out and explains why", async () => {
    const calls = mockApi(); renderAccount();
    const u = userEvent.setup();
    expect(await screen.findByText("riya.m@salasarservices.com")).toBeInTheDocument();
    await u.type(screen.getByLabelText("Current password"), "Old-Password-Here-1");
    await u.type(screen.getByLabelText("New password"), NEW);
    await u.type(screen.getByLabelText("Repeat the new password"), `${NEW}x`);
    await u.click(screen.getByRole("button", { name: "Change password" }));
    expect(screen.getByRole("alert")).toHaveTextContent("do not match");
    await u.type(screen.getByLabelText("Repeat the new password"), "{Backspace}");
    await u.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByText(/Password changed. You have been signed out everywhere/)).toBeInTheDocument();
    const sent = calls.find((c) => c.path === "/auth/change-password")!;
    expect(JSON.parse(sent.body!)).toEqual({ current_password: "Old-Password-Here-1", new_password: NEW });
    expect(calls.some((c) => c.path === "/auth/logout")).toBe(true);
  });

  it("warns about lockout on a wrong current password", async () => {
    mockApi(401); renderAccount();
    const u = userEvent.setup();
    await u.type(await screen.findByLabelText("Current password"), "nope");
    await u.type(screen.getByLabelText("New password"), NEW);
    await u.type(screen.getByLabelText("Repeat the new password"), NEW);
    await u.click(screen.getByRole("button", { name: "Change password" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/not correct.*lock the account for 15 minutes/);
  });
});

describe("api session renewal", () => {
  it("renews the session for /auth/me but never repeats a sign-in call", async () => {
    const seen: string[] = [];
    let renewed = false;
    globalThis.fetch = vi.fn(async (url: string) => {
      const path = String(url).replace("/api", ""); seen.push(path);
      if (path === "/auth/refresh") { renewed = true; return new Response("{}", { status: 200 }); }
      const ok = renewed && path === "/auth/me";
      return new Response(JSON.stringify(ok ? { email: "a@x.com" } : { detail: "Not signed in." }), { status: ok ? 200 : 401, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch;
    await expect(api("/auth/me")).resolves.toEqual({ email: "a@x.com" });
    expect(seen).toEqual(["/auth/me", "/auth/refresh", "/auth/me"]);
    seen.length = 0;
    await expect(api("/auth/change-password", { method: "POST" })).rejects.toThrow();
    expect(seen).toEqual(["/auth/change-password"]);
  });
});
