/** What the Nodes page is drawn with in both its shapes: the table on a wide
 *  screen, the cards and their sheet on a phone. */
import { Popover, theme } from 'antd';
import { useLayoutEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { fitCount } from '@/pages/Clients/tagFit';

/** Between two inbound chips. */
const CHIP_GAP = 4;

export function Dot({ color, size = 8, label }: { color: string; size?: number; label?: string }) {
  return (
    <span
      role={label ? 'img' : undefined}
      aria-label={label}
      style={{
        width: size,
        height: size,
        borderRadius: '50%',
        display: 'inline-block',
        flex: '0 0 auto',
        background: color,
      }}
    />
  );
}

export function Pill({ fg, bg, children }: { fg: string; bg: string; children: ReactNode }) {
  return (
    <span
      style={{
        fontSize: 10,
        lineHeight: '16px',
        padding: '0 6px',
        borderRadius: 6,
        color: fg,
        background: bg,
        whiteSpace: 'nowrap',
      }}
    >
      {children}
    </span>
  );
}

/** One thin load gauge; warm as it nears full. */
export function LoadBar({ pct, color }: { pct: number; color: string }) {
  const { token } = theme.useToken();
  const fill = pct >= 90 ? token.colorError : pct >= 75 ? token.colorWarning : color;
  return (
    <div style={{ height: 4, borderRadius: 2, overflow: 'hidden', background: token.colorFillSecondary }}>
      <div
        style={{
          width: `${Math.min(100, Math.max(0, pct))}%`,
          height: '100%',
          borderRadius: 2,
          background: fill,
          transition: 'width 0.3s',
        }}
      />
    </div>
  );
}

/** The phone's gauge: thicker than the table's, rounded, and one colour for
 *  every figure — each has its name and percent written over it there. Turns
 *  amber and then red at the given percents. */
export function PhoneBar({ pct, warnAt = 75, fullAt = 90 }: { pct: number; warnAt?: number; fullAt?: number }) {
  const level = pct >= fullAt ? 'is-full' : pct >= warnAt ? 'is-warn' : '';
  return (
    <div className="app-node-bar">
      {pct > 0 && <span className={level} style={{ width: `${Math.min(100, pct)}%` }} />}
    </div>
  );
}

/** Why a user is off on the node. */
export function OffPill({ reason }: { reason: string }) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  if (reason === 'quota' || reason === 'shared_quota') {
    return <Pill fg={token.colorErrorText} bg={token.colorErrorBg}>{t('nodes.list.offQuota')}</Pill>;
  }
  if (reason === 'expired') {
    return <Pill fg={token.colorErrorText} bg={token.colorErrorBg}>{t('nodes.list.offExpired')}</Pill>;
  }
  return <Pill fg={token.colorTextSecondary} bg={token.colorFillSecondary}>{t('nodes.list.offManual')}</Pill>;
}

/** A client's inbounds on the node, on one line: as many as fit, then a "+N"
 *  that opens the rest — as the Clients page shows them. Measured in a hidden
 *  copy of the line, and fitted again whenever the cell changes width. */
export function InboundChips({ tags }: { tags: string[] }) {
  const { token } = theme.useToken();
  const boxRef = useRef<HTMLDivElement>(null);
  const measureRef = useRef<HTMLDivElement>(null);
  const [shown, setShown] = useState(tags.length);
  const chip: CSSProperties = {
    flexShrink: 0,
    whiteSpace: 'nowrap',
    fontSize: 11,
    lineHeight: '18px',
    padding: '0 7px',
    borderRadius: 6,
    color: token.colorTextSecondary,
    background: token.colorFillSecondary,
  };
  // A re-fit is due when the tags change, not on every poll's fresh array.
  const signature = tags.join('\n');
  useLayoutEffect(() => {
    const box = boxRef.current;
    const measure = measureRef.current;
    if (!box || !measure) return undefined;
    const fit = () => {
      const widths = Array.from(measure.children, (el) => (el as HTMLElement).offsetWidth);
      const more = widths.pop() ?? 0;
      setShown(fitCount(widths, more, CHIP_GAP, box.clientWidth));
    };
    fit();
    const observer = new ResizeObserver(fit);
    observer.observe(box);
    return () => observer.disconnect();
  }, [signature]);
  const hidden = tags.slice(shown);
  return (
    <div
      ref={boxRef}
      style={{
        position: 'relative',
        display: 'flex',
        alignItems: 'center',
        gap: CHIP_GAP,
        overflow: 'hidden',
        minWidth: 0,
      }}
    >
      {/* Every chip and a "+N", laid out like the line and never seen: the
          widths `fitCount` works from. */}
      <div
        ref={measureRef}
        aria-hidden
        style={{
          position: 'absolute',
          visibility: 'hidden',
          pointerEvents: 'none',
          display: 'flex',
          gap: CHIP_GAP,
        }}
      >
        {tags.map((tag) => (
          <span key={tag} style={chip}>
            {tag}
          </span>
        ))}
        <span style={chip}>+{tags.length}</span>
      </div>
      {tags.slice(0, shown).map((tag) => (
        <span key={tag} style={chip}>
          {tag}
        </span>
      ))}
      {hidden.length > 0 && (
        // Click, not hover: a tap would fire both and flicker it shut.
        <Popover
          trigger="click"
          content={
            // One per line: a wrapped row keeps the width it was capped at, so
            // two long tags that do not fit side by side leave a blank half.
            // A column is as wide as its longest tag.
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'flex-start',
                gap: CHIP_GAP,
                maxHeight: 240,
                overflowY: 'auto',
              }}
            >
              {hidden.map((tag) => (
                <span
                  key={tag}
                  title={tag}
                  style={{ ...chip, maxWidth: 320, overflow: 'hidden', textOverflow: 'ellipsis' }}
                >
                  {tag}
                </span>
              ))}
            </div>
          }
        >
          <button type="button" style={{ ...chip, border: 0, fontFamily: 'inherit', cursor: 'pointer' }}>
            +{hidden.length}
          </button>
        </Popover>
      )}
    </div>
  );
}
