import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "../auth";
import Leads from "./Leads";

const lead = (n: number, over: Record<string, unknown> = {}) => ({
  id: `id-${n}`, lead_id: `SL${n}DEC26`, lead_date: "2026-12-01", company_name: `Sample Co ${n}`, contact_name: "Sample Contact",
  contact_email: null, contact_phone: null, product_type: "Group health", status: "allocated", allocated_to_name: "Karan D.",
  brokerage_received: null, net_premium: "250000.00", is_archived: false, updated_at: new Date().toISOString(), ...over,
});
const detail = (n: number, role = "manager") => ({
  ...lead(n), comments: [{ id: "c1", body: "Called the contact; quote requested.", created_by: "riya@salasarservices.com", created_at: new Date().toISOString() }],
  allocations: [{ seq: 1, from_name: "Neha P.", to_name: "Karan D.", edited_by: "aritra@salasarservices.com", edited_at: "2026-12-02T10:00:00Z" }], documents: [], _role: role,
});

function mockApi(role = "manager") {
  const urls: string[] = [];
  globalThis.fetch = vi.fn(async (url: string) => {
    const path = String(url).replace("/api", ""); urls.push(path);
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (path === "/auth/me") return json({ email: "asha@salasarservices.com", role, full_name: "Asha" });
    if (path.startsWith("/dashboard")) return json({ status_counts: { fresh: 1, allocated: 2, interested: 0, closed: 0, lost: 0 } });
    if (path.startsWith("/leads/id-")) return json(detail(Number(path.slice(10))));
    if (path.startsWith("/leads?")) return json({ total: 2, items: [lead(1), lead(2, { status: "closed" })] });
    return json({ detail: "Not found." }, 404);
  }) as typeof fetch;
  return urls;
}
const renderLeads = (url = "/leads") => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter initialEntries={[url]}><AuthProvider><Leads /></AuthProvider></MemoryRouter>
  </QueryClientProvider>);

describe("Leads", () => {
  it("lists leads with status chips and counts", async () => {
    mockApi(); renderLeads();
    expect(await screen.findByText("SL1DEC26")).toBeInTheDocument();
    expect(screen.getByText("Showing 1–2 of 2")).toBeInTheDocument();
    expect(await screen.findByRole("button", { name: /Allocated 2/ })).toBeInTheDocument();
  });

  it("sends the chosen status to the server", async () => {
    const urls = mockApi(); renderLeads();
    await screen.findByText("SL1DEC26");
    await userEvent.setup().click(screen.getByRole("button", { name: /Closed/ }));
    await vi.waitFor(() => expect(urls.some((u) => u.includes("status=closed"))).toBe(true));
  });

  it("opens the side panel with comments and allocation history", async () => {
    mockApi(); renderLeads();
    const u = userEvent.setup();
    await u.click(await screen.findByRole("button", { name: "SL1DEC26" }));
    const panel = await screen.findByLabelText("Lead details");
    expect(within(panel).getByText("Sample Co 1")).toBeInTheDocument();
    await u.click(within(panel).getByRole("tab", { name: /Comments/ }));
    expect(await within(panel).findByText("Called the contact; quote requested.")).toBeInTheDocument();
    expect(within(panel).getByRole("button", { name: "Post comment" })).toBeInTheDocument();
    await u.click(within(panel).getByRole("tab", { name: "Allocation" }));
    expect(within(panel).getByText("Neha P. → Karan D.")).toBeInTheDocument();
  });

  it("hides the comment box from viewers", async () => {
    mockApi("viewer"); renderLeads("/leads?lead=id-1");
    const panel = await screen.findByLabelText("Lead details");
    await userEvent.setup().click(await within(panel).findByRole("tab", { name: /Comments/ }));
    await within(panel).findByText("Called the contact; quote requested.");
    expect(within(panel).queryByRole("button", { name: "Post comment" })).toBeNull();
  });
});
