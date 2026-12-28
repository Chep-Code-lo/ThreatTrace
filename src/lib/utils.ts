import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";
export function cn(...inputs: ClassValue[]): string {
  return twMerge(clsx(inputs));
}
const numbers = new Intl.NumberFormat();
const timestamps = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});
export function formatNumber(value: number): string {
  return numbers.format(value);
}
export function formatBytes(value: number): string {
  if (value < 1024) return `${value} B`;
  const unit = Math.min(Math.floor(Math.log(value) / Math.log(1024)), 3);
  return `${(value / 1024 ** unit).toFixed(1)} ${["B", "KB", "MB", "GB"][unit]}`;
}
export function formatTime(value: number | null): string {
  if (value === null) return "Unknown time";
  const date = new Date(value);
  return Number.isFinite(date.getTime())
    ? timestamps.format(date)
    : "Invalid time";
}
export function toLocalInput(value: number | null): string {
  if (value === null) return "";
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return "";
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000)
    .toISOString()
    .slice(0, 16);
}
export function fromLocalInput(value: string): number | null {
  return value ? new Date(value).getTime() : null;
}
