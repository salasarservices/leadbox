import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { AuthProvider } from "../auth";
import Pipeline, { type Board, type Card } from "./Pipeline";

const card = (over: Partial<Card>): Card => ({ id: "c1", lead_id: "SL01DEC26", lead_date: "2026-12-01", company_name: "Sample Co", contact_name: null,
  product_type: "Fire & allied", allocated_to_name: null, net_premium: null, updated_at: "2026-12-16T05:00:00Z", has_policy: false, idle_days: 0, stale: false, ...over });
const board: Board = { products: ["Fire & allied"], people: ["Riya M."], stale_days: 7, columns: [
  { status: "fresh", count: 1, premium_total: "0.00", items: [card({})] },
  { status: "allocated", count: 1, premium_total: "250000.00", items: [card({ id: "c2", lead_id: "SL02DEC26", allocated_to_name: "Riya M.", net_premium: "250000.00", idle_days: 9, stale: true })] },
  { status: "interested", count: 0, premium_total: "0.00", items: [] },
  { status: "closed", count: 1, premium_total: "0.00", items: [card({ id: "c3", lead_id: "SL03DEC26", allocated_to_name: "Riya M." })] },
  { status: "lost", count: 4, premium_total: "0.00", items: [] },
] };

function mockApi(role: string) {
  const calls: { path: string; body?: string }[] = [];
  globalThis.fetch = vi.fn(async (url: string, init?: RequestInit) => {
    const path = String(url).replace("/api", ""); calls.push({ path, body: init?.body as string });
    const json = (b: unknown) => new Response(JSON.stringify(b), { status: 200, headers: { "Content-Type": "application/json" } });
    if (path === "/auth/me") return json({ email: "a@salasarservices.com", role, full_name: "A" });
    if (path.startsWith("/pipeline/")) return json({ id: "c1", status: "allocated" });
    return json(board);
  }) as typeof fetch;
  return calls;
}
const renderBoard = () => render(
  <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <MemoryRouter><AuthProvider><Pipeline /></AuthProvider></MemoryRouter></QueryClientProvider>);

describe("Pipeline", () => {
  it("shows stages with totals, stale and policy flags, and folds Lost away", async () => {
    mockApi("manager"); renderBoard();
    const alloc = await screen.findByRole("region", { name: /Allocated: 1 leads/ });
    expect(within(alloc).getAllByText(/₹2,50,000/)).toHaveLength(2);   // column total and the card
    expect(within(alloc).getByText("No update 9 d")).toBeInTheDocument();
    expect(screen.getByText("Policy copy needed")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Show 4" })).toBeInTheDocument();
  });

  it("asks who the lead is allocated to before moving it, then sends the move", async () => {
    const calls = mockApi("manager"); renderBoard();
    const u = userEvent.setup();
    await u.selectOptions(await screen.findByLabelText("Move SL01DEC26 to"), "allocated");
    const dialog = screen.getByRole("dialog", { name: "Move SL01DEC26 to Allocated" });
    await u.click(within(dialog).getByRole("button", { name: "Move to Allocated" }));
    expect(within(dialog).getByRole("alert")).toHaveTextContent("Name the person");
    await u.type(within(dialog).getByLabelText("Allocated to"), "Riya M.");
    await u.click(within(dialog).getByRole("button", { name: "Move to Allocated" }));
    await vi.waitFor(() => expect(calls.find((c) => c.path === "/pipeline/c1/move")).toBeTruthy());
    expect(JSON.parse(calls.find((c) => c.path === "/pipeline/c1/move")!.body!)).toMatchObject({ from_status: "fresh", to_status: "allocated", allocated_to_name: "Riya M." });
    expect(await screen.findByText("SL01DEC26 moved to Allocated.")).toBeInTheDocument();
  });

  it("lets viewers look but not move", async () => {
    mockApi("viewer"); renderBoard();
    await screen.findByRole("region", { name: /Fresh: 1 leads/ });
    expect(screen.queryByLabelText(/^Move SL/)).not.toBeInTheDocument();
    expect(screen.getByText(/Managers and admins can move cards/)).toBeInTheDocument();
  });
});
