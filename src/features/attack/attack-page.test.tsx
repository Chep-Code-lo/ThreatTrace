import { it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import AttackPage from "./attack-page";

const api = vi.hoisted(() => ({ attackMatrix: vi.fn(), technique: vi.fn() }));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
it("filters local mappings separately from observed alert severity and loads detail lazily", async () => {
  api.attackMatrix.mockResolvedValue({
    version: "test",
    source: "synthetic test",
    limitations: [],
    totalMapped: 1,
    totalObserved: 0,
    tactics: [{ id: "TA0002", name: "Execution", shortName: "execution" }],
    techniques: [
      {
        id: "T1059.001",
        name: "PowerShell",
        parentId: "T1059",
        tactics: ["execution"],
        mappedRules: 1,
        enabledRules: 0,
        observedAlerts: 0,
      },
    ],
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <AttackPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await screen.findByText("With current rules");
  await user.selectOptions(screen.getByLabelText("Coverage"), "observed");
  await screen.findByText("No matching techniques");
  await user.selectOptions(screen.getByLabelText("ATT&CK severity"), "high");
  await waitFor(() =>
    expect(api.attackMatrix).toHaveBeenLastCalledWith({
      severity: ["high"],
      source: null,
      from: null,
      to: null,
    }),
  );
  expect(api.technique).not.toHaveBeenCalled();
});
