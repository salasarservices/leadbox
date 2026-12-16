import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import History, { shown } from "./History";

describe("shown", () => {
  it("reads like a person would say it", () => {
    expect(shown("net_premium", "300000.00")).toBe("₹3,00,000");
    expect(shown("status", "interested")).toBe("Interested");
    expect(shown("lead_date", "2026-12-16")).toBe("16 December 2026");
    expect(shown("company_name", null)).toBe("—");
  });
});

describe("History", () => {
  it("lists who changed what, from and to", async () => {
    globalThis.fetch = vi.fn(async () => new Response(JSON.stringify([
      { at: new Date().toISOString(), action: "lead_updated", actor: "crm@salasarservices.com", actor_name: "Sample Person",
        changes: { status: { from: "allocated", to: "interested" }, net_premium: { from: null, to: "250000.00" } }, note: "added a comment" },
      { at: new Date().toISOString(), action: "lead_updated", actor: "a@salasarservices.com", actor_name: null, changes: {}, changes_recorded: true, note: null },
      { at: new Date().toISOString(), action: "lead_updated", actor: "b@salasarservices.com", actor_name: null, changes: {}, note: null },
    ]), { status: 200, headers: { "Content-Type": "application/json" } })) as typeof fetch;
    render(<QueryClientProvider client={new QueryClient()}><History leadId="x" /></QueryClientProvider>);
    expect(await screen.findByText(/Sample Person/)).toBeInTheDocument();
    expect(screen.getByText("Interested")).toBeInTheDocument();
    expect(screen.getByText("₹2,50,000")).toBeInTheDocument();
    expect(screen.getByText("Added a comment")).toBeInTheDocument();
    expect(screen.getAllByText("Saved with no changes")).toHaveLength(1);   // older entries just say "Lead updated"
    expect(screen.getAllByText("Lead updated")).toHaveLength(2);   // the entry with changes, and the older one
    expect(screen.getByText(/a@salasarservices.com/)).toBeInTheDocument();
  });
});
