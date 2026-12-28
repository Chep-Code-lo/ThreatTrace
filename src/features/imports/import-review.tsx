import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import { ArrowRight } from "lucide-react";
import { api } from "../../services/ipc";
import {
  defaultImportOptions,
  importFormats,
  type FieldMapping,
  type FileSelection,
  type ImportFormat,
  type ImportOptions,
  type MappingField,
} from "../../types/contracts";
import { formatBytes } from "../../lib/utils";
import { useImportStore } from "../../stores/import-store";
import { Dialog } from "../../components/ui/dialog";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
const mappingFields: { key: MappingField; label: string }[] = [
  { key: "timestamp", label: "Timestamp" },
  { key: "severity", label: "Severity" },
  { key: "message", label: "Message" },
  { key: "source", label: "Source" },
  { key: "host", label: "Host" },
  { key: "user", label: "User" },
  { key: "eventType", label: "Event type" },
  { key: "sourceIp", label: "Source IP" },
  { key: "destinationIp", label: "Destination IP" },
];
const optionalField = z.string().max(128);
const reviewSchema = z.object({
  timestamp: optionalField,
  severity: optionalField,
  message: optionalField,
  source: optionalField,
  host: optionalField,
  user: optionalField,
  eventType: optionalField,
  sourceIp: optionalField,
  destinationIp: optionalField,
  deduplicate: z.boolean(),
  batchSize: z.number().int().min(1).max(1000),
});
type ReviewValues = z.infer<typeof reviewSchema>;
function mappingValues(mapping: FieldMapping): ReviewValues {
  return {
    timestamp: mapping.timestamp ?? "",
    severity: mapping.severity ?? "",
    message: mapping.message ?? "",
    source: mapping.source ?? "",
    host: mapping.host ?? "",
    user: mapping.user ?? "",
    eventType: mapping.eventType ?? "",
    sourceIp: mapping.sourceIp ?? "",
    destinationIp: mapping.destinationIp ?? "",
    deduplicate: true,
    batchSize: 250,
  };
}
export function ImportReview({
  file,
  onClose,
}: {
  file: FileSelection | null;
  onClose: () => void;
}) {
  const [format, setFormat] = useState<ImportFormat | null>(null);
  const preview = useQuery({
    queryKey: ["preview", file?.id, format],
    queryFn: () =>
      api.previewImport(file?.id ?? "", { ...defaultImportOptions, format }),
    enabled: file !== null,
    staleTime: 60_000,
  });
  const form = useForm<ReviewValues>({
    resolver: zodResolver(reviewSchema),
    defaultValues: mappingValues(defaultImportOptions.mapping),
  });
  const { reset } = form;
  useEffect(() => {
    setFormat(null);
  }, [file?.id]);
  useEffect(() => {
    if (preview.data) reset(mappingValues(defaultImportOptions.mapping));
  }, [preview.data, reset]);
  function queue(values: ReviewValues) {
    if (!file || !preview.data) return;
    const mapping: FieldMapping = { ...defaultImportOptions.mapping };
    for (const field of mappingFields)
      mapping[field.key] = values[field.key] || null;
    const options: ImportOptions = {
      format: preview.data.format,
      mapping,
      deduplicate: values.deduplicate,
      batchSize: values.batchSize,
    };
    useImportStore.getState().enqueue([{ file, options }]);
    onClose();
  }
  return (
    <Dialog
      open={file !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title="Review log import"
      description={
        file
          ? `${file.name} · ${formatBytes(file.size)} · source file remains unchanged`
          : "Preview and map source records."
      }
    >
      <div className="format-row">
        <label htmlFor="import-format">File format</label>
        <select
          id="import-format"
          value={format ?? ""}
          onChange={(e) =>
            setFormat((e.target.value || null) as ImportFormat | null)
          }
        >
          <option value="">Auto detect</option>
          {importFormats.map((value) => (
            <option key={value} value={value}>
              {value.toUpperCase()}
            </option>
          ))}
        </select>
        {preview.data && (
          <span className="small-label">
            Detected: {preview.data.format.toUpperCase()}
          </span>
        )}
      </div>
      {preview.isPending ? (
        <LoadingState label="Reading a bounded preview…" />
      ) : preview.isError ? (
        <ErrorState
          error={preview.error}
          retry={() => void preview.refetch()}
        />
      ) : (
        preview.data && (
          <form onSubmit={form.handleSubmit(queue)}>
            {preview.data.format === "evtx" && (
              <p className="muted small">
                Windows Event Log · Each accepted record keeps its original
                binary frame and rendered XML. Keep the source file for shared
                templates. Its SHA-256 is available after a full import.
              </p>
            )}
            {preview.data.errors.length > 0 && (
              <div className="inline-error" role="alert">
                <strong>Preview record errors</strong>
                {preview.data.errors.map((error, index) => (
                  <p key={index}>{error}</p>
                ))}
                <p>
                  Import records all malformed rows and continues where the
                  format permits.
                </p>
              </div>
            )}
            <h3 className="form-section-title">
              Source preview{" "}
              <span className="count-badge">
                {preview.data.records.length} records
              </span>
            </h3>
            <pre className="preview-records">
              {JSON.stringify(preview.data.records, null, 2)}
            </pre>
            <h3 className="form-section-title">Field mapping</h3>
            <p className="muted small">
              Auto detect adapts to recognized field names in each record. A
              selected field must exist in every record. Missing timestamps
              remain unknown.
            </p>
            <div className="mapping-grid">
              {mappingFields.map((field) => (
                <label key={field.key}>
                  <span>{field.label}</span>
                  <select
                    {...form.register(field.key)}
                    aria-label={field.label}
                    aria-describedby={
                      preview.data?.mapping[field.key]
                        ? `mapping-${field.key}-hint`
                        : undefined
                    }
                  >
                    <option value="">Auto detect</option>
                    {preview.data?.fields.map((name) => (
                      <option key={name} value={name}>
                        {name}
                      </option>
                    ))}
                  </select>
                  {preview.data?.mapping[field.key] && (
                    <span
                      id={`mapping-${field.key}-hint`}
                      className="mapping-hint"
                    >
                      Suggested: {preview.data.mapping[field.key]}
                    </span>
                  )}
                  {form.formState.errors[field.key] && (
                    <span className="field-error">
                      {form.formState.errors[field.key]?.message}
                    </span>
                  )}
                </label>
              ))}
            </div>
            <div className="import-options">
              <label className="checkbox-label">
                <input type="checkbox" {...form.register("deduplicate")} />
                <div>
                  <strong>Skip duplicate records</strong>
                  <span>
                    Compare SHA-256 fingerprints with previously imported
                    records.
                  </span>
                </div>
              </label>
              <label className="batch-label">
                <span>Batch size</span>
                <select
                  {...form.register("batchSize", { valueAsNumber: true })}
                >
                  <option value="100">100 records</option>
                  <option value="250">250 records</option>
                  <option value="500">500 records</option>
                </select>
              </label>
            </div>
            <div className="dialog-footer">
              <span className="muted small">
                Up to two imports run at a time.
              </span>
              <Button type="submit" variant="primary">
                Queue import
                <ArrowRight size={15} />
              </Button>
            </div>
          </form>
        )
      )}
    </Dialog>
  );
}
