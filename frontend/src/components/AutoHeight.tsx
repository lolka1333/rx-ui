/** A box that follows its content's height with a transition instead of a jump.
 *
 *  CSS cannot transition to `height: auto`, so the content is measured
 *  (ResizeObserver) and the outer box is given that height in pixels — the
 *  first measurement lands without animating, every later change glides. While
 *  a change is in flight the box clips, so growing content is uncovered rather
 *  than spilling out; once it settles the clip is lifted again, or it would cut
 *  the focus rings of the controls along the edges. */
import { useLayoutEffect, useRef, useState, type ReactNode } from 'react';

export function AutoHeight({ children }: { children: ReactNode }) {
  const inner = useRef<HTMLDivElement>(null);
  const last = useRef<number | null>(null);
  const [height, setHeight] = useState<number | undefined>(undefined);
  const [moving, setMoving] = useState(false);

  useLayoutEffect(() => {
    const el = inner.current;
    if (!el) return;
    const observer = new ResizeObserver(() => {
      const next = el.offsetHeight;
      if (last.current !== null && Math.abs(last.current - next) > 0.5) setMoving(true);
      last.current = next;
      setHeight(next);
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  return (
    <div
      className="app-auto-height"
      style={{ height, overflow: moving ? 'hidden' : undefined }}
      onTransitionEnd={(e) => {
        if (e.target === e.currentTarget) setMoving(false);
      }}
    >
      {/* flow-root keeps the children's margins inside what is measured. */}
      <div ref={inner} style={{ display: 'flow-root' }}>
        {children}
      </div>
    </div>
  );
}
