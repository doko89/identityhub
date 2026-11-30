import { cleanup, fireEvent, render, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AccountAttrsPage } from "./AccountAttrsPage";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const phone = { key: "phone", type: "string", multi: false, user_editable: true, user_visible: true };
const dept = { key: "dept", type: "string", multi: false, user_editable: false, user_visible: true };

describe("AccountAttrsPage", () => {
  it("shows read-only values and saves editable ones only", async () => {
    let saved: unknown = null;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
        if (String(url) === "/api/account/attrs" && init?.method === "PUT") {
          saved = JSON.parse(String(init.body));
          return Response.json({ attrs: { dept: "eng", phone: "555-0100" } });
        }
        return Response.json({ defs: [phone, dept], attrs: { dept: "eng" } });
      }),
    );
    const { getByText, getByLabelText, getByRole } = render(
      <MemoryRouter>
        <AccountAttrsPage />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getByText("eng")).toBeDefined());

    fireEvent.change(getByLabelText(/phone/), { target: { value: "555-0100" } });
    fireEvent.click(getByRole("button", { name: "Save" }));
    await waitFor(() => expect(getByText("Saved.", { exact: false })).toBeDefined());
    // Read-only keys are displayed but never sent back.
    expect(saved).toEqual({ phone: "555-0100" });
  });

  it("explains an empty attribute set", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => Response.json({ defs: [], attrs: {} })));
    const { getByText } = render(
      <MemoryRouter>
        <AccountAttrsPage />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(getByText("Your administrator has not shared", { exact: false })).toBeDefined(),
    );
  });

  it("surfaces server errors", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ error: "boom" }, { status: 500 })),
    );
    const { getByText } = render(
      <MemoryRouter>
        <AccountAttrsPage />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getByText("boom")).toBeDefined());
  });
});
