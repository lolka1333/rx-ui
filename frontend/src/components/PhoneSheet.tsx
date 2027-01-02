/** A sheet that comes up from the bottom of a phone, and the screens inside it:
 *  a deeper one slides in over the last, the way back is in the head. What they
 *  are built of is here too — groups of rows. */
import { Drawer } from 'antd';
import { CheckOutlined, CloseOutlined, LeftOutlined, RightOutlined } from '@ant-design/icons';
import { Fragment, useContext, useId, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { SheetFrame, useGlide, usePull, useStillPage, type SheetNav } from './sheetNav';

export function PhoneSheet({
  open,
  onClose,
  children,
}: {
  open: boolean;
  onClose: () => void;
  /** Made anew on every opening, so that each starts from the beginning. */
  children: ReactNode;
}) {
  const titleId = useId();
  const { panel, handlers } = usePull(open, onClose);
  useStillPage(open);
  // Opened again before it has finished closing, it still holds the last ones.
  const [was, setWas] = useState(open);
  const [round, setRound] = useState(0);
  if (open !== was) {
    setWas(open);
    if (open) setRound(round + 1);
  }
  return (
    <Drawer
      open={open}
      onClose={onClose}
      placement="bottom"
      size="auto"
      closable={false}
      destroyOnHidden
      rootClassName="app-sheet"
      aria-labelledby={titleId}
      panelRef={panel}
    >
      <SheetFrame value={{ titleId, onClose, pull: handlers }}>
        <Fragment key={round}>{children}</Fragment>
      </SheetFrame>
    </Drawer>
  );
}

export interface SheetScreen {
  key: string;
  title: string;
  sub?: ReactNode;
  body: ReactNode;
  /** Stays at the bottom while the rest scrolls. */
  foot?: ReactNode;
}

/** The head and the screens. They lie in the order given: a deeper one after
 *  those it opens from. */
export function SheetScreens({ nav, screens }: { nav: SheetNav; screens: SheetScreen[] }) {
  const { t } = useTranslation();
  const { titleId, onClose, pull } = useContext(SheetFrame);
  const box = useGlide(nav.at);
  const place = (key: string) =>
    key === nav.at ? 'is-up' : nav.path.includes(key) ? 'is-left' : 'is-right';
  return (
    <>
      <div className="app-sheet-head" {...pull}>
        <span className="app-sheet-grip" aria-hidden />
        <button
          type="button"
          className={`app-sheet-round app-sheet-back${nav.at === nav.root ? ' is-away' : ''}`}
          aria-label={t('common.back')}
          onClick={() => nav.leave(nav.at)}
        >
          <LeftOutlined />
        </button>
        <div className="app-sheet-titles">
          {screens.map(({ key, title, sub }) => (
            <div
              key={key}
              className={`app-sheet-title ${place(key)}${key === nav.root ? '' : ' is-deep'}`}
            >
              <span id={key === nav.at ? titleId : undefined}>{title}</span>
              {sub != null && <span className="app-sheet-sub">{sub}</span>}
            </div>
          ))}
        </div>
        <button type="button" className="app-sheet-round" aria-label={t('common.close')} onClick={onClose}>
          <CloseOutlined />
        </button>
      </div>
      <div ref={box} className="app-sheet-views">
        {screens.map(
          ({ key, body, foot }, i) =>
            nav.seen(key) && (
              <div
                key={key}
                className={`app-sheet-view ${place(key)}${nav.pushed(key) ? ' is-pushed' : ''}`}
                style={{ zIndex: i }}
              >
                <div className="app-sheet-inner">
                  {body}
                  {foot && <div className="app-sheet-foot">{foot}</div>}
                </div>
              </div>
            ),
        )}
      </div>
    </>
  );
}

/** One line of a group: a figure, or something to tap. */
export function SheetRow({
  label,
  value,
  note,
  icon,
  danger,
  disabled,
  onClick,
}: {
  label: string;
  value?: ReactNode;
  /** Said under the line: what a table keeps in a tooltip. */
  note?: string | null;
  /** In place of the arrow, when the tap leads out of the sheet. */
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className={danger ? 'app-sheet-row-label is-danger' : 'app-sheet-row-label'}>{label}</span>
      {value != null && <span className="app-sheet-row-value">{value}</span>}
      {onClick && (icon ?? (value != null && <RightOutlined className="app-sheet-row-more" />))}
      {note && <span className="app-sheet-row-note">{note}</span>}
    </>
  );
  return onClick ? (
    <button type="button" className="app-sheet-row" disabled={disabled} onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className="app-sheet-row">{body}</div>
  );
}

/** One of several to choose from; its group is a `radiogroup`. */
export function SheetPick({
  label,
  badge,
  sub,
  checked,
  disabled,
  onPick,
}: {
  label: string;
  badge?: ReactNode;
  sub?: string;
  checked: boolean;
  disabled?: boolean;
  onPick: () => void;
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={checked}
      className="app-sheet-row is-pick"
      disabled={disabled}
      onClick={onPick}
    >
      <span className="app-sheet-pick-text">
        <span className="app-sheet-pick-name">
          {label}
          {badge}
        </span>
        {sub && <span className="app-sheet-sub">{sub}</span>}
      </span>
      <CheckOutlined className="app-sheet-pick-mark" aria-hidden />
    </button>
  );
}
