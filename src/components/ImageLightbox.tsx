import { useEffect } from "react";
import * as Dialog from "@radix-ui/react-dialog";
import { ChevronLeft, ChevronRight, ShieldCheck, X } from "lucide-react";
import type { LightboxImageItem } from "../types/assistant";

interface ImageLightboxProps {
  items: LightboxImageItem[];
  activeIndex: number | null;
  onClose: () => void;
  onChangeIndex: (nextIndex: number) => void;
}

export function ImageLightbox({
  items,
  activeIndex,
  onClose,
  onChangeIndex,
}: ImageLightboxProps) {
  const isOpen = activeIndex !== null && activeIndex >= 0 && activeIndex < items.length;
  const current = isOpen ? items[activeIndex] : null;
  const hasMultiple = items.length > 1;

  useEffect(() => {
    if (!isOpen || !hasMultiple || activeIndex === null) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === "ArrowLeft") {
        event.preventDefault();
        onChangeIndex((activeIndex - 1 + items.length) % items.length);
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        onChangeIndex((activeIndex + 1) % items.length);
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [activeIndex, hasMultiple, isOpen, items.length, onChangeIndex]);

  return (
    <Dialog.Root
      open={isOpen}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-slate-950/78 backdrop-blur-md" />
        <Dialog.Content
          aria-describedby={undefined}
          className="fixed left-1/2 top-1/2 z-50 flex max-h-[90vh] w-[min(92vw,860px)] -translate-x-1/2 -translate-y-1/2 flex-col overflow-hidden rounded-3xl border border-white/15 bg-slate-900/92 text-slate-100 shadow-2xl outline-none backdrop-blur-xl"
        >
          <div className="flex items-center justify-between border-b border-white/10 px-5 py-3.5">
            <div className="min-w-0">
              <Dialog.Title className="truncate text-sm font-semibold text-white">
                {current?.title ?? "高清原图预览"}
              </Dialog.Title>
              {current && (
                <div className="mt-0.5 flex items-center gap-2 text-xs text-slate-300">
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/20 px-2 py-0.5 text-[11px] font-medium text-emerald-300">
                    <ShieldCheck className="h-3 w-3" />
                    {current.sourceLabel}
                  </span>
                  {hasMultiple && activeIndex !== null && (
                    <span className="tabular-nums text-slate-400">
                      {activeIndex + 1} / {items.length}
                    </span>
                  )}
                </div>
              )}
            </div>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="关闭大图预览"
                className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-white/15 bg-white/5 text-slate-200 transition hover:bg-white/15"
              >
                <X className="h-4 w-4" />
              </button>
            </Dialog.Close>
          </div>

          <div className="relative flex flex-1 items-center justify-center bg-slate-950/60 p-5">
            {current && (
              <img
                src={current.dataUri}
                alt={current.title}
                className="max-h-[62vh] w-auto rounded-2xl border border-white/10 object-contain shadow-xl"
              />
            )}

            {hasMultiple && activeIndex !== null && (
              <>
                <button
                  type="button"
                  aria-label="上一张"
                  onClick={() =>
                    onChangeIndex((activeIndex - 1 + items.length) % items.length)
                  }
                  className="absolute left-4 inline-flex h-10 w-10 items-center justify-center rounded-full border border-white/20 bg-slate-900/80 text-white shadow-lg transition hover:bg-slate-800"
                >
                  <ChevronLeft className="h-5 w-5" />
                </button>
                <button
                  type="button"
                  aria-label="下一张"
                  onClick={() => onChangeIndex((activeIndex + 1) % items.length)}
                  className="absolute right-4 inline-flex h-10 w-10 items-center justify-center rounded-full border border-white/20 bg-slate-900/80 text-white shadow-lg transition hover:bg-slate-800"
                >
                  <ChevronRight className="h-5 w-5" />
                </button>
              </>
            )}
          </div>

          {current && (
            <div className="flex items-center justify-between border-t border-white/10 px-5 py-3 text-xs text-slate-300">
              <span>{current.caption}</span>
              <span className="text-[11px] text-slate-400">按 Esc 关闭 · 左右方向键切换</span>
            </div>
          )}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
