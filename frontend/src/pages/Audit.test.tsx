import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import Audit from "./Audit";

function mockApi() {
  const urls: string[] = [];
  globalThis.fetch = vi.fn(async (url: string) => {
    const path = String(url).replace("/api", ""); urls.push(path);
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { "Content-Type": "application/json" } });
    if (path === "/audit/actors") return json([{ email: "crm@salasarservices.com", name: "Sample Person" }]);
    return json({ total: 2, items: [
      { id: 2, at: "2026-12-16T09:00:00Z", actor: "crm@salasarservices.com", actor_name: "Sample Person", action: "lead_updated",
        entity: "lead", entity_id: "SL04DEC26", ip: "10.0.0.1", warning: false, summary: "changed Status",
        changes: { status: { from: "interested", to: "closed" } } },
      { id: 1, at: "2026-12-16T08:00:00Z", actor: "x@salasarservices.com", actor_name: null, action: "login_failed",
        entity: null, entity_id: null, ip: "10.0.0.2", warning: true, summary: null, changes: {} },
    ] });
  }) as typeof fetch;
  return urls;
}
const renderAudit = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter><Audit /></MemoryRouter></QueryClientProvider>);

describe("Audit log", () => {
  it("shows who did what, with field changes and warnings", async () => {
    mockApi(); renderAudit();
    expect(await screen.findByText("Sample Person")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "SL04DEC26" })).toHaveAttribute("href", "/leads?q=SL04DEC26");
    expect(screen.getByText("Closed")).toBeInTheDocument();
    expect(screen.getByText(/Wrong email or password/)).toHaveTextContent("⚠");
  });

  it("sends filters to the server and to the CSV link", async () => {
    const urls = mockApi(); renderAudit();
    const u = userEvent.setup();
    await screen.findByText("Sample Person");
    await u.click(screen.getByRole("button", { name: "Warnings" }));
    await u.selectOptions(screen.getByLabelText("Person"), "crm@salasarservices.com");
    await vi.waitFor(() => expect(urls.some((p) => p.includes("category=warnings") && p.includes("actor=crm%40salasarservices.com"))).toBe(true));
    expect(screen.getByRole("link", { name: "Download CSV" }).getAttribute("href")).toContain("category=warnings");
  });
});
