/** What a phone sheet runs on, apart from what it draws (PhoneSheet.tsx): being
 *  pulled shut, the way through its screens, and its change of height. */
import {
  createContext,
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type PointerEvent,
} from 'react';

/** Pulled this far down, the sheet closes when let go; less, when flicked. */
const CLOSE_PULL = 110;
const FLICK_PULL = 24;
const FLICK_SPEED = 0.5; // px per ms
/** A finger that has rested this long before letting go did not flick. */
const FLICK_REST_MS = 80;

/** The sheet follows a finger that takes it by the head. Only the head: the
 *  rest of it scrolls. */
export function usePull(open: boolean, onClose: () => void) {
  const panel = useRef<HTMLDivElement>(null);
  // `speed` is that of the last moves, not of the whole pull: a flick may end a
  // slow one.
  const pull = useRef<{ from: number; by: number; at: number; speed: number } | null>(null);
  const settle = useCallback(() => {
    pull.current = null;
    if (!panel.current) return;
    panel.current.style.transition = 'transform 0.22s cubic-bezier(0.2, 0.8, 0.2, 1)';
    panel.current.style.transform = '';
  }, []);
  // A pull that closed the sheet leaves it down there. It goes back as the sheet
  // opens, which may be before it has finished closing.
  useLayoutEffect(() => {
    if (open) settle();
  }, [open, settle]);
  const handlers = {
    onPointerDown: (e: PointerEvent<HTMLElement>) => {
      if ((e.target as Element).closest('button')) return;
      e.currentTarget.setPointerCapture(e.pointerId);
      pull.current = { from: e.clientY, by: 0, at: e.timeStamp, speed: 0 };
    },
    onPointerMove: (e: PointerEvent<HTMLElement>) => {
      const held = pull.current;
      if (!held || !panel.current) return;
      const by = Math.max(0, e.clientY - held.from);
      const now = (by - held.by) / Math.max(1, e.timeStamp - held.at);
      pull.current = { ...held, by, at: e.timeStamp, speed: (held.speed + now) / 2 };
      panel.current.style.transition = 'none';
      panel.current.style.transform = `translateY(${by}px)`;
    },
    onPointerUp: (e: PointerEvent<HTMLElement>) => {
      if (!pull.current) return;
      const { by, at, speed } = pull.current;
      const flicked = by > FLICK_PULL && speed > FLICK_SPEED && e.timeStamp - at < FLICK_REST_MS;
      // Closing carries on from where the finger left it.
      if (by > CLOSE_PULL || flicked) {
        pull.current = null;
        onClose();
      } else settle();
    },
    onPointerCancel: settle,
  };
  return { panel, handlers };
}

/** Whether a finger on `from` has something of its own to scroll. */
function scrolls(from: Element) {
  for (let el: Element | null = from; el && el !== document.body; el = el.parentElement) {
    if (el.scrollHeight <= el.clientHeight) continue;
    if (/auto|scroll/.test(getComputedStyle(el).overflowY)) return true;
  }
  return false;
}

/** Text picked out in a field: a finger there may be moving the ends of it. */
function picksText(el: Element) {
  if (el !== document.activeElement || !('selectionStart' in el && 'selectionEnd' in el)) return false;
  return el.selectionStart !== el.selectionEnd;
}

/** Keeps the page under an open sheet where it is. The drawer locks the page by
 *  its overflow, and iOS does not hold to that for a finger: where there is
 *  nothing to scroll in the sheet, or beside it, the page would go instead. */
export function useStillPage(open: boolean) {
  useEffect(() => {
    if (!open) return;
    const hold = (e: TouchEvent) => {
      // Two fingers zoom. Where there is something to scroll, it does not pass
      // on to the page: `overscroll-behavior`.
      if (e.touches.length > 1 || !e.cancelable || !(e.target instanceof Element)) return;
      if (!scrolls(e.target) && !picksText(e.target)) e.preventDefault();
    };
    document.addEventListener('touchmove', hold, { passive: false });
    return () => document.removeEventListener('touchmove', hold);
  }, [open]);
}

/** What a sheet hands to its head. */
export const SheetFrame = createContext<{
  titleId: string;
  onClose: () => void;
  pull: ReturnType<typeof usePull>['handlers'] | null;
}>({ titleId: '', onClose: () => undefined, pull: null });

export type SheetNav = ReturnType<typeof useSheetNav>;

/** The screens of a sheet, one step deeper at a time. `start` is the way to the
 *  one it opens on, the first being the sheet's own. */
export function useSheetNav(start: readonly string[]) {
  const [first] = useState(start);
  const [path, setPath] = useState(start);
  // A screen is made on the first visit, then kept until the sheet closes: it
  // has to be there to slide away.
  const [seen, setSeen] = useState(start);
  return {
    path,
    at: path[path.length - 1],
    root: first[0],
    seen: (key: string) => seen.includes(key),
    /** Made by a tap, rather than there as the sheet came up. */
    pushed: (key: string) => !first.includes(key),
    show: (key: string) => {
      setPath((p) => (p.includes(key) ? p : [...p, key]));
      setSeen((s) => (s.includes(key) ? s : [...s, key]));
    },
    /** Back to what this one was opened from; nothing when it is not open. */
    leave: (key: string) => {
      setPath((p) => {
        const i = p.indexOf(key);
        return i > 0 ? p.slice(0, i) : p;
      });
    },
  };
}

/** As long as the screens slide: `--sheet-slide` in styles/phone-sheet.css. */
const SLIDE = { duration: 340, easing: 'cubic-bezier(0.32, 0.72, 0, 1)' };

/** Takes the sheet from one height to another instead of letting it jump: as the
 *  screens change, and as the one that is up grows or shrinks by itself. */
export function useGlide(at: string) {
  const box = useRef<HTMLDivElement>(null);
  const growth = useRef<Animation | null>(null);
  // The height it was last at rest at, or is on its way to.
  const height = useRef<number | null>(null);
  useLayoutEffect(() => {
    const el = box.current;
    const inner = el?.querySelector<HTMLElement>('.is-up > .app-sheet-inner');
    if (!el || !inner) return;
    const moving = () => growth.current?.playState === 'running';
    const glide = () => {
      // Mid-way too, when one is turned back before it got there.
      const from = moving() ? el.offsetHeight : height.current;
      growth.current?.cancel();
      const to = el.offsetHeight;
      height.current = to;
      if (from === null || from === to) return;
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
      growth.current = el.animate([{ height: `${from}px` }, { height: `${to}px` }], SLIDE);
    };
    glide();
    let known = inner.offsetHeight;
    const watch = new ResizeObserver(() => {
      if (inner.offsetHeight !== known) {
        known = inner.offsetHeight;
        glide();
        // Otherwise it is the window that changed: nothing to follow.
      } else if (!moving()) height.current = el.offsetHeight;
    });
    watch.observe(inner);
    watch.observe(el);
    return () => watch.disconnect();
  }, [at]);
  return box;
}
