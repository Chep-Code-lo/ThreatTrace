import { create } from "zustand";
import type { FileSelection, ImportOptions } from "../types/contracts";
export interface QueuedImport {
  file: FileSelection;
  options: ImportOptions;
}
interface ImportStore {
  files: FileSelection[];
  queue: QueuedImport[];
  starting: boolean;
  queueError: string | null;
  addFiles: (files: FileSelection[]) => void;
  removeFile: (id: string) => void;
  enqueue: (items: QueuedImport[]) => void;
  removeQueuedFile: (id: string) => void;
  setStarting: (value: boolean) => void;
  setQueueError: (error: string | null) => void;
  clearQueue: () => void;
}
export const useImportStore = create<ImportStore>((set) => ({
  files: [],
  queue: [],
  starting: false,
  queueError: null,
  addFiles: (files) =>
    set((state) => ({
      files: [
        ...state.files,
        ...files.filter(
          (file) => !state.files.some((existing) => existing.id === file.id),
        ),
      ],
    })),
  removeFile: (id) =>
    set((state) => ({ files: state.files.filter((file) => file.id !== id) })),
  enqueue: (items) =>
    set((state) => ({
      queue: [...state.queue, ...items],
      files: state.files.filter(
        (file) => !items.some((item) => item.file.id === file.id),
      ),
      queueError: null,
    })),
  removeQueuedFile: (id) =>
    set((state) => ({
      queue: state.queue.filter((item) => item.file.id !== id),
    })),
  setStarting: (starting) => set({ starting }),
  setQueueError: (queueError) => set({ queueError }),
  clearQueue: () => set({ queue: [], queueError: null }),
}));
