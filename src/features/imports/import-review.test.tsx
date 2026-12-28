import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ImportReview } from "./import-review";
import { useImportStore } from "../../stores/import-store";
import { emptyMapping } from "../../types/contracts";
const mocked = vi.hoisted(() => ({ previewImport: vi.fn() }));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  api: mocked,
}));
describe("reviewed imports", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    useImportStore.setState({
      files: [],
      queue: [],
      starting: false,
      queueError: null,
    });
  });
  it("queues explicit field mapping and deduplication settings after preview", async () => {
    mocked.previewImport.mockResolvedValue({
      format: "csv",
      fields: ["computer_name", "description"],
      records: [{ computer_name: "host-1", description: "log record" }],
      errors: [],
      mapping: { ...emptyMapping, message: "description" },
    });
    const onClose = vi.fn();
    const file = { id: "opaque-grant", name: "logs.csv", size: 200 };
    useImportStore.getState().addFiles([file]);
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <ImportReview file={file} onClose={onClose} />
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await screen.findByText("Field mapping");
    await user.selectOptions(screen.getByLabelText("Host"), "computer_name");
    await user.selectOptions(screen.getByLabelText("Message"), "description");
    await user.click(screen.getByLabelText(/Skip duplicate records/));
    await user.click(screen.getByRole("button", { name: /Queue import/ }));
    await waitFor(() =>
      expect(useImportStore.getState().queue).toHaveLength(1),
    );
    const queued = useImportStore.getState().queue[0];
    expect(queued?.options.mapping.host).toBe("computer_name");
    expect(queued?.options.mapping.message).toBe("description");
    expect(queued?.options.deduplicate).toBe(false);
    expect(queued?.file.id).toBe("opaque-grant");
    expect(onClose).toHaveBeenCalledOnce();
  });
  it("keeps automatic mapping for mixed-shape records despite preview suggestions", async () => {
    mocked.previewImport.mockResolvedValue({
      format: "jsonl",
      fields: ["timestamp", "message", "user", "source_ip", "destination_ip"],
      records: [
        {
          timestamp: "2026-01-01T00:00:00Z",
          message: "Process started",
          user: "analyst",
        },
        {
          timestamp: "2026-01-01T00:00:01Z",
          message: "Network event",
          source_ip: "192.0.2.1",
        },
        { message: "DNS event", destination_ip: "198.51.100.2" },
        { message: "Source record without optional fields" },
      ],
      errors: [],
      mapping: {
        ...emptyMapping,
        timestamp: "timestamp",
        message: "message",
        user: "user",
        sourceIp: "source_ip",
        destinationIp: "destination_ip",
      },
    });
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <ImportReview
          file={{
            id: "mixed-shape-grant",
            name: "sample-events.jsonl",
            size: 600,
          }}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    await screen.findByText("Field mapping");
    expect(screen.getByLabelText("Source IP")).toHaveValue("");
    expect(screen.getByLabelText("User")).toHaveValue("");
    expect(screen.getByText("Suggested: source_ip")).toBeInTheDocument();
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: /Queue import/ }));
    await waitFor(() =>
      expect(useImportStore.getState().queue).toHaveLength(1),
    );
    expect(useImportStore.getState().queue[0]?.options.mapping).toEqual(
      emptyMapping,
    );
    expect(useImportStore.getState().queue[0]?.options.format).toBe("jsonl");
  });
  it("shows preview failure and does not queue the file", async () => {
    mocked.previewImport.mockRejectedValue(
      new Error("Selected file is no longer available"),
    );
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <ImportReview
          file={{ id: "expired", name: "logs.json", size: 1 }}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Selected file is no longer available",
    );
    expect(useImportStore.getState().queue).toHaveLength(0);
    expect(
      screen.queryByRole("button", { name: /Queue import/ }),
    ).not.toBeInTheDocument();
  });
  it.each(["xml", "evtx"] as const)(
    "previews and queues explicit %s selections",
    async (format) => {
      mocked.previewImport.mockImplementation(async (_id, options) => ({
        format: options.format ?? "text",
        fields: ["message"],
        records: [
          {
            message:
              options.format === format ? "Audit & review" : "Original log",
          },
        ],
        errors: [],
        mapping: emptyMapping,
      }));
      render(
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <ImportReview
            file={{ id: "export-id", name: "events.log", size: 512 }}
            onClose={() => {}}
          />
        </QueryClientProvider>,
      );
      const user = userEvent.setup();
      await screen.findByText("Field mapping");
      await user.selectOptions(screen.getByLabelText("File format"), format);
      await screen.findByText(/Audit & review/);
      expect(mocked.previewImport).toHaveBeenLastCalledWith(
        "export-id",
        expect.objectContaining({ format }),
      );
      await user.click(screen.getByRole("button", { name: /Queue import/ }));
      await waitFor(() =>
        expect(useImportStore.getState().queue[0]?.options.format).toBe(format),
      );
    },
  );
});
