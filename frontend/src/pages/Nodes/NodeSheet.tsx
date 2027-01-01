/** A node on a phone, in a sheet over the cards: its load, the pages that edit
 *  it, its figures and every action the table's menu has. Its clients open in
 *  the same sheet, one step deeper. */
import { Drawer, Pagination, Tooltip, theme } from 'antd';
import {
  ApiOutlined,
  BranchesOutlined,
  CheckOutlined,
  CloseOutlined,
  CloudServerOutlined,
  ExportOutlined,
  LeftOutlined,
  RightOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import {
  useCallback,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type PointerEvent,
  type ReactNode,
} from 'react';
import { useTranslation } from 'react-i18next';
import type { Client, NodeState, NodeView } from '@/api/types';
import { fmtBytes } from '@/lib/format';
import type { TrafficSnapshotMap } from '@/pages/Clients/groups';
import {
  TRAFFIC_LIVE,
  clientFigures,
  onlineCount,
  readAt,
  useClientPages,
  xrayAhead,
  type NodeShares,
} from './figures';
import { NodeLoad, NodeTraffic } from './NodeCards';
import { Dot, InboundChips, OffPill, PhoneBar, Pill } from './parts';

/** Pulled this far down, the sheet closes when let go; less, when flicked. */
const CLOSE_PULL = 110;
const FLICK_PULL = 24;
const FLICK_SPEED = 0.5; // px per ms
/** A finger that has rested this long before letting go did not flick. */
const FLICK_REST_MS = 80;

/** The sheet follows a finger that takes it by the head. Only the head: the
 *  rest of it scrolls. */
function usePull(open: boolean, onClose: () => void) {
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

/** Both views share the sheet's scroll; each starts from its top, and the client
 *  list does on every page too. The ref goes on a direct child of the sheet. */
function useFromTop<T extends HTMLElement>(page?: number) {
  const child = useRef<T>(null);
  useLayoutEffect(() => {
    child.current?.parentElement?.scrollTo(0, 0);
  }, [page]);
  return child;
}

interface NodeSheetProps {
  node: NodeView;
  open: boolean;
  onClose: () => void;
  shares: NodeShares;
  /** The node's client rows of each email. */
  nodeRows: Map<string, Client[]>;
  inboundTag: (id: string) => string | undefined;
  totals: TrafficSnapshotMap;
  localEmails: Set<string>;
  latest: string | null;
  ownVersion: string | null;
  stateColor: (s: NodeState) => string;
  /** One of the table's menu actions, by its key. */
  onAction: (key: string) => void;
}

export function NodeSheet({ node, open, onClose, onAction, ...rest }: NodeSheetProps) {
  const { t } = useTranslation();
  const titleId = useId();
  const [showClients, setShowClients] = useState(false);
  const { panel, handlers } = usePull(open, onClose);
  const { state, latency_ms } = node.status;
  // Any action leads off the sheet: to another page, or to a dialog of its own.
  const act = (key: string) => {
    onClose();
    onAction(key);
  };
  return (
    <Drawer
      open={open}
      onClose={onClose}
      placement="bottom"
      size="auto"
      closable={false}
      rootClassName="app-node-sheet"
      aria-labelledby={titleId}
      panelRef={panel}
      afterOpenChange={(shown) => {
        if (!shown) setShowClients(false);
      }}
      title={
        <div className="app-node-sheet-head" {...handlers}>
          <span className="app-node-sheet-grip" aria-hidden />
          {showClients && (
            <button
              type="button"
              className="app-node-round"
              aria-label={t('common.back')}
              onClick={() => setShowClients(false)}
            >
              <LeftOutlined />
            </button>
          )}
          <div className="app-node-sheet-title">
            <span id={titleId}>{showClients ? t('nodes.clients') : node.name}</span>
            <span className="app-node-card-sub">
              {showClients ? (
                node.name
              ) : (
                <>
                  <span style={{ color: rest.stateColor(state) }}>{t(`nodes.state.${state}`)}</span>
                  {state === 'online' && latency_ms != null && ` · ${latency_ms} ms`}
                </>
              )}
            </span>
          </div>
          <button type="button" className="app-node-round" aria-label={t('common.close')} onClick={onClose}>
            <CloseOutlined />
          </button>
        </div>
      }
    >
      {showClients ? (
        <SheetClients {...rest} />
      ) : (
        <SheetMain node={node} {...rest} act={act} onClients={() => setShowClients(true)} />
      )}
    </Drawer>
  );
}

type SheetRest = Omit<NodeSheetProps, 'node' | 'open' | 'onClose' | 'onAction'>;

function SheetMain({
  node,
  shares,
  latest,
  ownVersion,
  stateColor,
  act,
  onClients,
}: SheetRest & { node: NodeView; act: (key: string) => void; onClients: () => void }) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const pagesRow = useFromTop<HTMLDivElement>();
  const { state, detail, info } = node.status;
  // What goes through the node's API needs the node answering.
  const reachable = state === 'online';
  const ahead = xrayAhead(node, latest);
  const panelNote = !info
    ? null
    : !info.panel_version
      ? t('nodes.panelVersionUnknown')
      : ownVersion != null && info.panel_version !== ownVersion
        ? t('nodes.panelVersionDiffers', { version: ownVersion })
        : null;
  const pages = [
    { key: 'inbounds', icon: <CloudServerOutlined />, label: t('sidebar.inbounds'), disabled: false },
    { key: 'outbounds', icon: <ApiOutlined />, label: t('sidebar.outbounds'), disabled: !reachable },
    { key: 'rules', icon: <BranchesOutlined />, label: t('sidebar.rules'), disabled: !reachable },
    { key: 'xray-settings', icon: <SettingOutlined />, label: 'Xray', disabled: !reachable },
  ];
  return (
    <>
      {!reachable && detail && (
        <p className="app-node-sheet-detail" style={{ color: stateColor(state) }}>
          {detail}
        </p>
      )}
      <NodeLoad node={node} />

      <div ref={pagesRow} className="app-node-sheet-pages">
        {pages.map(({ key, icon, label, disabled }) => (
          <button key={key} type="button" disabled={disabled} onClick={() => act(key)}>
            <span>{icon}</span>
            {label}
          </button>
        ))}
      </div>

      <div className="app-node-group">
        <Row
          label={t('nodes.clients')}
          value={`${onlineCount(shares)} / ${node.traffic.clients}`}
          onClick={shares.length > 0 ? onClients : undefined}
        />
        {info && (
          <Row
            label="Xray"
            onClick={reachable ? () => act('xray') : undefined}
            value={
              <>
                {info.xray_version ?? '?'}
                {!info.xray_running ? (
                  <Pill fg={token.colorWarningText} bg={token.colorWarningBg}>
                    {t('nodes.xrayStopped')}
                  </Pill>
                ) : (
                  ahead !== null &&
                  ahead <= 0 && (
                    <CheckOutlined style={{ color: token.colorSuccess }} aria-label={t('nodes.xray.upToDate')} />
                  )
                )}
                {ahead !== null && ahead > 0 && <span className="app-node-update">↑ {latest}</span>}
              </>
            }
          />
        )}
        {info && (
          <Row
            label={t('nodes.panelColumn')}
            value={
              <span style={{ color: panelNote ? token.colorWarningText : undefined }}>
                {info.panel_version ? `v${info.panel_version}` : '?'}
              </span>
            }
            note={panelNote}
          />
        )}
        <Row
          label={t('nodes.traffic')}
          value={<NodeTraffic node={node} shares={shares} />}
          // Of a node that answers they are seconds old, and go without saying.
          note={
            !reachable && node.traffic.updated_at
              ? t('nodes.trafficReadAt', { time: readAt(node.traffic.updated_at) })
              : null
          }
        />
      </div>

      <div className="app-node-group">
        <Row label={t('nodes.xray.restart')} disabled={!reachable} onClick={() => act('restart')} />
        <Row label={t('nodes.openPanel')} icon={<ExportOutlined />} onClick={() => act('open')} />
        <Row label={t('common.edit')} onClick={() => act('edit')} />
        <Row label={t('common.delete')} danger onClick={() => act('delete')} />
      </div>
    </>
  );
}

/** One line of a group: a figure, or something to tap. */
function Row({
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
  /** Said under the line: what the table keeps in a tooltip. */
  note?: string | null;
  icon?: ReactNode;
  danger?: boolean;
  disabled?: boolean;
  onClick?: () => void;
}) {
  const body = (
    <>
      <span className={danger ? 'app-node-row-label is-danger' : 'app-node-row-label'}>{label}</span>
      {value != null && <span className="app-node-row-value">{value}</span>}
      {onClick && (icon ?? (value != null && <RightOutlined className="app-node-row-more" />))}
      {note && <span className="app-node-row-note">{note}</span>}
    </>
  );
  return onClick ? (
    <button type="button" className="app-node-row" disabled={disabled} onClick={onClick}>
      {body}
    </button>
  ) : (
    <div className="app-node-row">{body}</div>
  );
}

function SheetClients({ shares, nodeRows, inboundTag, totals, localEmails }: SheetRest) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const { shown, paged, pager } = useClientPages(shares);
  const list = useFromTop<HTMLDivElement>(pager.current);
  return (
    <>
      <div ref={list} className="app-node-group">
        {shown.map(({ email, share }) => {
          const { terms, here, total, pct, expires, moving } = clientFigures(
            email,
            share,
            nodeRows.get(email) ?? [],
            inboundTag,
            totals,
          );
          return (
            <div key={email} className="app-node-person">
              <div className="app-node-person-line">
                <Dot
                  color={share.online ? token.colorSuccess : 'var(--text-3)'}
                  label={share.online ? t('clients.statusOnline') : t('clients.statusOffline')}
                />
                <span className="app-node-person-name">{email}</span>
                {!localEmails.has(email) && (
                  <Tooltip title={t('nodes.onlyOnNode')}>
                    <span>
                      <Pill fg={token.colorWarningText} bg={token.colorWarningBg}>
                        {t('nodes.onlyOnNodeShort')}
                      </Pill>
                    </span>
                  </Tooltip>
                )}
                <span className="app-node-person-now" style={{ color: TRAFFIC_LIVE }}>
                  {moving && share.uplink_bps > 0 && `↑ ${fmtBytes(share.uplink_bps)}/s `}
                  {moving && share.downlink_bps > 0 && `↓ ${fmtBytes(share.downlink_bps)}/s`}
                </span>
              </div>
              <InboundChips tags={terms.inbounds} />
              {/* Red only once the limit is used up, as in the table. */}
              {terms.limit != null && <PhoneBar pct={pct} warnAt={80} fullAt={100} />}
              <div className="app-node-person-line is-muted">
                <span style={{ flex: 1 }}>
                  {terms.limit != null
                    ? `${fmtBytes(total)} / ${fmtBytes(terms.limit)}`
                    : `${fmtBytes(here)} · ${t('nodes.list.noLimit')}`}
                </span>
                {terms.off ? (
                  <OffPill reason={terms.off} />
                ) : (
                  expires && (
                    <span style={{ color: expires.soon ? token.colorWarningText : undefined }}>
                      {t('nodes.list.expires')}: {expires.short}
                    </span>
                  )
                )}
              </div>
            </div>
          );
        })}
      </div>
      {/* The page number is not typed in: that would bring the keyboard up. */}
      {paged && <Pagination {...pager} simple={{ readOnly: true }} showSizeChanger={false} align="center" />}
    </>
  );
}
