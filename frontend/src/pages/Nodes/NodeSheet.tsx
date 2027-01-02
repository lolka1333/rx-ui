/** A node on a phone, in a sheet over the cards: its load, the pages that edit
 *  it, its figures and every action the table's menu has. Its clients and its xray
 *  version open in the same sheet, one step deeper. */
import { Pagination, Tooltip, theme } from 'antd';
import {
  ApiOutlined,
  BranchesOutlined,
  CheckOutlined,
  CloudServerOutlined,
  ExportOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useLayoutEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import type { Client, NodeState, NodeView } from '@/api/types';
import { PhoneSheet, SheetRow, SheetScreens } from '@/components/PhoneSheet';
import { useSheetNav } from '@/components/sheetNav';
import { useXrayScreens } from '@/components/xrayScreens';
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

interface NodeSheetProps {
  node: NodeView;
  open: boolean;
  /** Opens on its xray version; the node is one step back. */
  onXray?: boolean;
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

export function NodeSheet({ open, onClose, ...rest }: NodeSheetProps) {
  return (
    <PhoneSheet open={open} onClose={onClose}>
      <NodeScreens {...rest} onClose={onClose} />
    </PhoneSheet>
  );
}

function NodeScreens({ node, onXray, onClose, onAction, ...rest }: Omit<NodeSheetProps, 'open'>) {
  const { t } = useTranslation();
  const nav = useSheetNav(onXray ? ['node', 'xray'] : ['node']);
  const { state, latency_ms, info } = node.status;
  const xray = useXrayScreens({
    nav,
    node,
    currentVersion: info?.xray_version ?? null,
    running: info?.xray_running ?? true,
    sub: node.name,
    onInstalled: () => nav.leave('xray'),
  });
  // Any other action leads off the sheet: to another page, or to a dialog.
  const act = (key: string) => {
    onClose();
    onAction(key);
  };
  return (
    <SheetScreens
      nav={nav}
      screens={[
        {
          key: 'node',
          title: node.name,
          sub: (
            <>
              <span style={{ color: rest.stateColor(state) }}>{t(`nodes.state.${state}`)}</span>
              {state === 'online' && latency_ms != null && ` · ${latency_ms} ms`}
            </>
          ),
          body: (
            <SheetMain
              node={node}
              {...rest}
              act={act}
              onClients={() => nav.show('clients')}
              onXray={() => nav.show('xray')}
            />
          ),
        },
        { key: 'clients', title: t('nodes.clients'), sub: node.name, body: <SheetClients {...rest} /> },
        ...xray,
      ]}
    />
  );
}

type SheetRest = Omit<NodeSheetProps, 'node' | 'open' | 'onXray' | 'onClose' | 'onAction'>;

function SheetMain({
  node,
  shares,
  latest,
  ownVersion,
  stateColor,
  act,
  onClients,
  onXray,
}: SheetRest & {
  node: NodeView;
  act: (key: string) => void;
  onClients: () => void;
  onXray: () => void;
}) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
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

      <div className="app-node-sheet-pages">
        {pages.map(({ key, icon, label, disabled }) => (
          <button key={key} type="button" disabled={disabled} onClick={() => act(key)}>
            <span>{icon}</span>
            {label}
          </button>
        ))}
      </div>

      <div className="app-sheet-group">
        <SheetRow
          label={t('nodes.clients')}
          value={`${onlineCount(shares)} / ${node.traffic.clients}`}
          onClick={shares.length > 0 ? onClients : undefined}
        />
        {info && (
          <SheetRow
            label="Xray"
            onClick={reachable ? onXray : undefined}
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
          <SheetRow
            label={t('nodes.panelColumn')}
            value={
              <span style={{ color: panelNote ? token.colorWarningText : undefined }}>
                {info.panel_version ? `v${info.panel_version}` : '?'}
              </span>
            }
            note={panelNote}
          />
        )}
        <SheetRow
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

      <div className="app-sheet-group">
        <SheetRow label={t('nodes.xray.restart')} disabled={!reachable} onClick={() => act('restart')} />
        <SheetRow label={t('nodes.openPanel')} icon={<ExportOutlined />} onClick={() => act('open')} />
        <SheetRow label={t('common.edit')} onClick={() => act('edit')} />
        <SheetRow label={t('common.delete')} danger onClick={() => act('delete')} />
      </div>
    </>
  );
}

function SheetClients({ shares, nodeRows, inboundTag, totals, localEmails }: SheetRest) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const { shown, paged, pager } = useClientPages(shares);
  const { current } = pager;
  // Every page from its top.
  const list = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    list.current?.closest('.app-sheet-view')?.scrollTo(0, 0);
  }, [current]);
  return (
    <>
      <div ref={list} className="app-sheet-group">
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
