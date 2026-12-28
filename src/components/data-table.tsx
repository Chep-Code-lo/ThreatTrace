import { useRef } from "react";
import {
  flexRender,
  getCoreRowModel,
  useReactTable,
  type ColumnDef,
} from "@tanstack/react-table";
import { useVirtualizer } from "@tanstack/react-virtual";
import { EmptyState } from "./states";
export function DataTable<T>({
  data,
  columns,
  onSelect,
  label,
  height = 470,
}: {
  data: T[];
  columns: ColumnDef<T>[];
  onSelect?: (record: T) => void;
  label: string;
  height?: number;
}) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const table = useReactTable({
    data,
    columns,
    getCoreRowModel: getCoreRowModel(),
  });
  const rows = table.getRowModel().rows;
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => 48,
    overscan: 8,
  });
  const virtualRows = virtualizer.getVirtualItems();
  if (!rows.length)
    return (
      <EmptyState
        title="No matching records"
        description="Try adjusting the filters or import a local log file."
      />
    );
  const first = virtualRows[0];
  const last = virtualRows.at(-1);
  return (
    <div ref={scrollRef} className="table-scroll" style={{ maxHeight: height }}>
      <table aria-label={label}>
        <thead>
          {table.getHeaderGroups().map((group) => (
            <tr key={group.id}>
              {group.headers.map((header) => (
                <th key={header.id} style={{ width: header.getSize() }}>
                  {flexRender(
                    header.column.columnDef.header,
                    header.getContext(),
                  )}
                </th>
              ))}
            </tr>
          ))}
        </thead>
        <tbody>
          {first && first.start > 0 && (
            <tr aria-hidden="true">
              <td
                colSpan={columns.length}
                style={{ height: first.start, padding: 0 }}
              />
            </tr>
          )}
          {virtualRows.map((virtualRow) => {
            const row = rows[virtualRow.index];
            if (!row) return null;
            return (
              <tr
                key={row.id}
                ref={virtualizer.measureElement}
                data-index={virtualRow.index}
                className={onSelect ? "selectable-row" : ""}
                tabIndex={onSelect ? 0 : undefined}
                onClick={() => onSelect?.(row.original)}
                onKeyDown={(e) => {
                  if (onSelect && (e.key === "Enter" || e.key === " ")) {
                    e.preventDefault();
                    onSelect(row.original);
                  }
                }}
                style={{ height: 48 }}
              >
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>
                    {flexRender(cell.column.columnDef.cell, cell.getContext())}
                  </td>
                ))}
              </tr>
            );
          })}
          {last && virtualizer.getTotalSize() > last.end && (
            <tr aria-hidden="true">
              <td
                colSpan={columns.length}
                style={{
                  height: virtualizer.getTotalSize() - last.end,
                  padding: 0,
                }}
              />
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
