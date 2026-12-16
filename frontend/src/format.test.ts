import { actionLabel, ago, delta, initials, inr } from "./format";
import { fyStart } from "./pages/Dashboard";
import { stash, take } from "./handoff";

describe("formatting", () => {
  it("writes rupees in lakh and crore style", () => {
    expect(inr("485000.00")).toBe("₹4,85,000");
    expect(inr(12500000)).toBe("₹1,25,00,000");
  });
  it("describes change against the previous period", () => {
    expect(delta("18", "15", "vs October")).toEqual({ text: "+3 vs October", up: true });
    expect(delta("3", "5", "vs October")).toEqual({ text: "-2 vs October", up: false });
    expect(delta("0", "0", "vs October").text).toBe("no change vs October");
    expect(delta("185000", "165000", "vs October", true).text).toBe("+12% vs October");
  });
  it("says how long ago something happened", () => {
    const now = Date.parse("2026-12-16T10:00:00Z");
    expect(ago("2026-12-16T09:59:30Z", now)).toBe("just now");
    expect(ago("2026-12-16T08:00:00Z", now)).toBe("2 h ago");
    expect(ago("2026-12-15T09:00:00Z", now)).toBe("Yesterday");
    expect(ago("2026-12-06T10:00:00Z", now)).toBe("10 days ago");
    expect(ago("2026-12-16T08:00:00", now)).toBe("2 h ago"); // no zone marker means UTC
    expect(ago("2026-12-16T13:30:00+05:30", now)).toBe("2 h ago");
  });
  it("labels actions and initials", () => {
    expect(actionLabel("comment_added")).toBe("Comment added");
    expect(actionLabel("something_new")).toBe("Something new");
    expect(initials("Riya M.")).toBe("RM");
  });
  it("finds the start of the financial year", () => {
    expect(fyStart("2026-11")).toBe("2026-04");
    expect(fyStart("2027-01")).toBe("2026-04");
    expect(fyStart("2026-04")).toBe("2026-04");
  });
});

describe("password handoff", () => {
  it("is wiped after one read", () => {
    stash("a@salasarservices.com", "secret");
    expect(take()).toEqual({ email: "a@salasarservices.com", password: "secret" });
    expect(take()).toBeNull();
  });
});
