import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AdminAuditPage, exportFileName } from "./AdminAuditPage";

// Radix opens its menu on pointerdown, not click.
function openMenu(trigger: HTMLElement) {
  fireEvent.pointerDown(trigger, { button: 0, ctrlKey: false, pointerType: "mouse" });
}

function closeMenu() {
  fireEvent.keyDown(document.activeElement ?? document.body, { key: "Escape" });
}

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const entry = {
  id: 7,
  at: "2026-11-17T10:00:00Z",
  actor_user_id: "11111111-1111-1111-1111-111111111111",
  actor_username: "bob",
  actor_display_name: "Bob B",
  application_id: null,
  method: "password",
  result: "failure",
  ip: "10.0.0.1",
  detail: { reason: "bad password" },
};

describe("AdminAuditPage", () => {
  it("lists entries and filters by method", async () => {
    const seen: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL | Request) => {
        seen.push(String(url));
        return Response.json({ entries: [entry], total: 1 });
      }),
    );
    const { getByRole, getByText } = render(
      <MemoryRouter>
        <AdminAuditPage />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getByText("bob")).toBeDefined());
    expect(getByText("10.0.0.1")).toBeDefined();
    const trigger = getByRole("button", { name: "Filter by method" });
    openMenu(trigger);
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: "totp" }));
    fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: "password" }));
    closeMenu();
    await waitFor(() => expect(trigger.textContent).toContain("password, totp"));
    fireEvent.click(getByRole("button", { name: "Filter" }));
    await waitFor(() => expect(seen.length).toBeGreaterThan(1));
    expect(seen[seen.length - 1]).toContain("method=password%2Ctotp");
    expect(seen[seen.length - 1]).not.toContain("result=");
  });

  it("unchecking every method goes back to any method", async () => {
    const seen: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL | Request) => {
        seen.push(String(url));
        return Response.json({ entries: [entry], total: 1 });
      }),
    );
    const { getByRole, getByText } = render(
      <MemoryRouter>
        <AdminAuditPage />
      </MemoryRouter>,
    );
    await waitFor(() => expect(getByText("bob")).toBeDefined());
    const trigger = getByRole("button", { name: "Filter by method" });
    openMenu(trigger);
    const ldap = await screen.findByRole("menuitemcheckbox", { name: "ldap" });
    fireEvent.click(ldap);
    await waitFor(() => expect(ldap.getAttribute("aria-checked")).toBe("true"));
    fireEvent.click(ldap);
    await waitFor(() => expect(ldap.getAttribute("aria-checked")).toBe("false"));
    closeMenu();
    await waitFor(() => expect(trigger.textContent).toContain("Any method"));
    fireEvent.click(getByRole("button", { name: "Filter" }));
    await waitFor(() => expect(seen.length).toBeGreaterThan(1));
    expect(seen[seen.length - 1]).not.toContain("method=");
  });

  it("downloads the CSV with the active filters", async () => {
    const seen: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string | URL | Request) => {
        const u = String(url);
        seen.push(u);
        if (u.startsWith("/api/admin/audit/export")) {
          return new Response("id,at\n7,now\n", {
            headers: { "Content-Disposition": 'attachment; filename="audit-export-x.csv"' },
          });
        }
        return Response.json({ entries: [entry], total: 1 });
      }),
    );
    const createURL = vi.fn(() => "blob:fake");
    const revokeURL = vi.fn();
    Object.defineProperty(window.URL, "createObjectURL", { value: createURL, writable: true });
    Object.defineProperty(window.URL, "revokeObjectURL", { value: revokeURL, writable: true });
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    try {
      const { getByRole, getByText } = render(
        <MemoryRouter>
          <AdminAuditPage />
        </MemoryRouter>,
      );
      await waitFor(() => expect(getByText("10.0.0.1")).toBeDefined());
      openMenu(getByRole("button", { name: "Filter by result" }));
      fireEvent.click(await screen.findByRole("menuitemcheckbox", { name: "failure" }));
      closeMenu();
      fireEvent.click(getByRole("button", { name: "Filter" }));
      await waitFor(() => expect(seen.some((u) => u.includes("result=failure"))).toBe(true));
      fireEvent.click(getByRole("button", { name: "Export CSV" }));
      await waitFor(() => expect(createURL).toHaveBeenCalled());
      expect(clickSpy).toHaveBeenCalled();
      expect(revokeURL).toHaveBeenCalledWith("blob:fake");
      expect(seen.some((u) => u.startsWith("/api/admin/audit/export") && u.includes("result=failure"))).toBe(
        true,
      );
    } finally {
      clickSpy.mockRestore();
    }
  });

  it("falls back to the raw id when the actor name is missing", async () => {
    const bare = { ...entry, actor_username: null, actor_display_name: null };
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => Response.json({ entries: [bare], total: 1 })),
    );
    const { getByText, queryByText } = render(
      <MemoryRouter>
        <AdminAuditPage />
      </MemoryRouter>,
    );
    await waitFor(() =>
      expect(getByText("11111111-1111-1111-1111-111111111111")).toBeDefined(),
    );
    expect(queryByText("bob")).toBeNull();
  });
});

describe("exportFileName", () => {
  it("honors Content-Disposition and falls back", () => {
    expect(exportFileName('attachment; filename="audit-export-1.csv"')).toBe("audit-export-1.csv");
    expect(exportFileName(null)).toBe("audit-export.csv");
    expect(exportFileName("attachment")).toBe("audit-export.csv");
  });
});
