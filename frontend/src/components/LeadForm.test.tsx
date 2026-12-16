import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import LeadForm, { validate } from "./LeadForm";

const base = { lead_date: "2026-12-16", company_name: "Sample Co", contact_name: "", contact_phone: "", contact_email: "", product_type: "", status: "fresh", allocated_to_name: "", net_premium: "", brokerage_received: "", comment: "" };

describe("validate", () => {
  it("accepts a minimal lead", () => expect(validate(base)).toEqual({}));
  it("needs a company or a contact", () => expect(validate({ ...base, company_name: " " }).company_name).toBeDefined());
  it("checks email and amounts", () => {
    const e = validate({ ...base, contact_email: "nope", net_premium: "12abc", brokerage_received: "1,25,000.50" });
    expect(e.contact_email).toBeDefined(); expect(e.net_premium).toBeDefined(); expect(e.brokerage_received).toBeUndefined();
  });
  it("needs a person once a lead is allocated", () => {
    expect(validate({ ...base, status: "allocated" }).allocated_to_name).toBeDefined();
    expect(validate({ ...base, status: "allocated", allocated_to_name: "Karan D." })).toEqual({});
  });
});

function setup(path = { calls: [] as { path: string; method?: string; body?: string }[] }) {
  globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const p = String(url).replace("/api", ""); path.calls.push({ path: p, method: init?.method, body: init?.body as string });
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } });
    if (p.startsWith("/dashboard")) return json({ status_counts: {}, team: [{ name: "Karan D." }] });
    if (p.startsWith("/leads/duplicates")) return json([{ id: "x", lead_id: "SL01NOV26", contact_name: "Sample", company_name: "Old Co", status: "lost" }]);
    if (p === "/leads" && init?.method === "POST") return json({ id: "new-1", lead_id: "SL01DEC26" }, 201);
    return json({ detail: "Not found." }, 404);
  }) as typeof fetch;
  return path;
}
const renderForm = (onSaved = vi.fn()) => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><LeadForm onClose={() => {}} onSaved={onSaved} /></QueryClientProvider>);

describe("LeadForm (new lead)", () => {
  it("blocks an empty save and explains why", async () => {
    const rec = setup(); renderForm();
    await userEvent.setup().click(screen.getByRole("button", { name: "Create lead" }));
    expect(await screen.findByText("Enter a company or a contact name.")).toBeInTheDocument();
    expect(rec.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("warns about a shared phone, then still saves", async () => {
    const rec = setup(); const saved = vi.fn(); renderForm(saved);
    const u = userEvent.setup();
    await u.type(screen.getByLabelText("Company"), "New Co");
    await u.type(screen.getByLabelText("Phone"), "+91 98765 43210");
    await u.tab();
    expect(await screen.findByRole("status")).toHaveTextContent(/already on a lead.*SL01NOV26/);
    await u.type(screen.getByLabelText("Net premium (₹)"), "2,50,000");
    await u.click(screen.getByRole("button", { name: "Create lead" }));
    await vi.waitFor(() => expect(saved).toHaveBeenCalledWith("new-1"));
    const post = rec.calls.find((c) => c.method === "POST")!;
    expect(JSON.parse(post.body!)).toMatchObject({ company_name: "New Co", status: "fresh", net_premium: "250000" });
  });
});
