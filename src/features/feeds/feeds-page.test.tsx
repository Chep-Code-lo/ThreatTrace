import { it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import FeedsPage from "./feeds-page";
const api = vi.hoisted(() => ({
  selectFeed: vi.fn(),
  localFeeds: vi.fn(),
  feedJobs: vi.fn(),
  importFeed: vi.fn(),
  cancelFeed: vi.fn(),
}));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
it("asks for a source and local format, never an endpoint", async () => {
  api.localFeeds.mockResolvedValue([]);
  api.feedJobs.mockResolvedValue([]);
  api.selectFeed.mockResolvedValue({
    name: "feed.json",
    id: "selection",
    size: 64,
  });
  api.importFeed.mockRejectedValue(new Error("Selected file changed"));
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <FeedsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "Choose feed" }));
  await screen.findByText(/feed.json/);
  expect(api.importFeed).not.toHaveBeenCalled();
  await user.selectOptions(screen.getByLabelText("Feed format"), "stix");
  await user.click(screen.getByText("Import feed"));
  expect(await screen.findByText("Selected file changed")).toBeVisible();
  expect(api.importFeed).toHaveBeenCalledWith("selection", "stix", "feed.json");
});
