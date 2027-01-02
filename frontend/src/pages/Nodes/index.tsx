/** Nodes — other panels this one manages.
 *
 *  One dense row per node: whether it answers, its xray, its load, its clients
 *  and their traffic; under it, the clients themselves. A phone has no room for
 *  the row: a card there, and a sheet for the rest (NodeCards.tsx,
 *  NodeSheet.tsx). A node is an ordinary panel that issued a node key (its
 *  Settings → Access); the address and that key are all this side needs. Its
 *  xray is updated, rolled back and restarted from here, through its own API.
 *  Status is probed live by the backend on every refresh, so the page polls. */
import {
  App,
  Button,
  Card,
  Dropdown,
  Form,
  Grid,
  Input,
  Modal,
  Pagination,
  Switch,
  Table,
  Tooltip,
  Typography,
  theme,
} from 'antd';
import type { MenuProps } from 'antd';
import {
  ApiOutlined,
  BranchesOutlined,
  CheckOutlined,
  CloudDownloadOutlined,
  CloudServerOutlined,
  ClusterOutlined,
  DeleteOutlined,
  EditOutlined,
  ExportOutlined,
  MoreOutlined,
  PlusOutlined,
  ReloadOutlined,
  SettingOutlined,
} from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
} from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useLoadState } from '@/api/loadState';
import { LoadError, LoadStale } from '@/components/LoadState';
import { XrayUpdatesModal } from '@/components/XrayUpdatesModal';
import { fmtBytes } from '@/lib/format';
import { useDashboardOverview } from '@/api/overview';
import { useInboundsFilter } from '@/stores/inboundsFilter';
import { usePointAt } from '@/components/serverScopeHooks';
import { useNav } from '@/stores/nav';
import type {
  Client,
  Inbound,
  NodeCreate,
  NodeState,
  NodeUpdate,
  NodeView,
  XrayRelease,
} from '@/api/types';
import type { TrafficSnapshotMap } from '@/pages/Clients/groups';
import { mergeNodeTraffic, type NodeSharesMap } from '@/pages/Clients/nodeTraffic';
import { NodeCards, NodesBar } from './NodeCards';
import { NodeSheet } from './NodeSheet';
import {
  DISK_COLOR,
  MEMORY_COLOR,
  TRAFFIC_LIVE,
  clientFigures,
  isMoving,
  loadOf,
  onlineCount,
  readAt,
  useClientPages,
  xrayAhead,
  type NodeShares,
} from './figures';
import { Dot, InboundChips, LoadBar, OffPill, Pill } from './parts';

/** A node that went down shows within one tick; the probe itself is bounded at
 *  5 s on the backend, so ticks never pile up. */
const POLL_MS = 10_000;
/** Adding or re-pointing a node waits on the node's answer (up to 5 s). */
const SAVE_TIMEOUT = 20_000;
/** A restart answers once the node's xray is back with every inbound pushed;
 *  the backend waits 30 s for that. */
const RESTART_TIMEOUT = 40_000;
/** How long a node's clients take to fold away: `node-reveal-fold` in
 *  styles/nodes.css. */
const FOLD_MS = 180;
/** The expand toggle's column. */
const EXPAND_COLUMN = 44;
/** Each column as wide as what it shows, so a wide screen does not pull a
 *  node's figures apart; a longer name still widens its own. */
const NODE_COLUMNS = { node: 260, xray: 150, panel: 100, load: 170, clients: 100, traffic: 200 };

export function Nodes() {
  const { t } = useTranslation();
  const { message, modal } = App.useApp();
  const qc = useQueryClient();
  const { token } = theme.useToken();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.md;
  // `undefined` = closed, `null` = adding, a node = editing it.
  const [editing, setEditing] = useState<NodeView | null | undefined>(undefined);
  // Whose xray version is being picked. Kept through the dialog's closing
  // animation; `seq` mounts it afresh on every open, so a pick made for one
  // node, or before an install, does not greet the next one.
  const [xrayFor, setXrayFor] = useState<{ id: string; seq: number } | null>(null);
  const [xrayOpen, setXrayOpen] = useState(false);
  // On a phone, whose sheet is up. The node is kept while the sheet slides away.
  const [sheet, setSheet] = useState<{ id: string; open: boolean; onXray?: boolean } | null>(null);
  // Rows showing their clients, and those folding away: a folding row stays
  // expanded until its closing animation has played, then goes.
  const [open, setOpen] = useState<string[]>([]);
  const [folding, setFolding] = useState<string[]>([]);
  const foldTimers = useRef(new Map<string, number>());
  useEffect(() => {
    const timers = foldTimers.current;
    return () => timers.forEach((id) => window.clearTimeout(id));
  }, []);
  // Pages stay mounted; a hidden one must not keep asking every node, nor
  // listen: other pages refresh the same keys (the server switch the nodes, the
  // sidebar the overview), and each answer would re-render this one unseen.
  const isActive = useNav((st) => st.current === 'nodes');
  const goTo = useNav((st) => st.setCurrent);
  const showInboundsOf = useInboundsFilter((st) => st.setServer);
  // Asks first when the page holds unsaved edits for the server it shows.
  const pointAt = usePointAt();

  const nodesQ = useQuery({
    queryKey: ['nodes'],
    queryFn: async () => (await apiClient.get<NodeView[]>('/nodes', { timeout: SAVE_TIMEOUT })).data,
    refetchInterval: isActive ? POLL_MS : false,
    subscribed: isActive,
  });
  // Same keys as the Clients page, so the two pages share one cache.
  const trafficQ = useQuery({
    queryKey: ['nodes-traffic'],
    queryFn: async () => (await apiClient.get<NodeSharesMap>('/nodes/traffic')).data,
    refetchInterval: isActive ? POLL_MS : false,
    subscribed: isActive,
  });
  // Polled too: the nodes' rows in it carry each user's limit and expiry.
  const clientsQ = useQuery({
    queryKey: ['clients-global', null],
    queryFn: async () => (await apiClient.get<Client[]>('/clients')).data,
    refetchInterval: isActive ? POLL_MS : false,
    subscribed: isActive,
  });
  // This panel's own usage per email: with the nodes' shares, what a user's
  // limit is held to.
  const statsQ = useQuery({
    queryKey: ['clients-stats'],
    queryFn: async () => (await apiClient.get<TrafficSnapshotMap>('/clients/stats')).data,
    refetchInterval: isActive ? POLL_MS : false,
    subscribed: isActive,
  });
  // The nodes' inbounds, for the tags of a client's rows.
  const nodeInboundsQ = useQuery({
    queryKey: ['nodes-inbounds'],
    queryFn: async () => (await apiClient.get<Inbound[]>('/nodes/inbounds')).data,
    refetchInterval: isActive ? POLL_MS : false,
    subscribed: isActive,
  });
  const page = useLoadState([nodesQ], [trafficQ, clientsQ, statsQ, nodeInboundsQ]);
  const nodes = nodesQ.data ?? [];
  // The newest stable xray, for the "↑" mark. The same query as this panel's
  // own update dialog, so the two share one read of GitHub. Not part of the
  // page's load state: GitHub out of reach is no reason to grey the nodes out.
  const releasesQ = useQuery({
    queryKey: ['xray-releases', 'official'],
    queryFn: async () =>
      (await apiClient.get<XrayRelease[]>('/xray/releases', { params: { limit: 6 } })).data,
    enabled: isActive && nodes.length > 0,
    subscribed: isActive,
    staleTime: 5 * 60_000,
    retry: false,
  });
  const latest = releasesQ.data?.find((r) => !r.prerelease)?.tag ?? null;
  // This panel's own version, for a node's to be held against: the sidebar
  // polls the same query, so this asks nothing more.
  const ownVersion = useDashboardOverview({ subscribed: isActive }).data?.panel_version ?? null;
  // Per node: its clients, from the per-email map the backend serves.
  const byNode = useMemo(() => {
    const out = new Map<string, NodeShares>();
    for (const [email, shares] of Object.entries(trafficQ.data ?? {})) {
      // A user that left the node still counts toward its limit, but is not
      // one of the node's clients any more.
      for (const share of shares.filter((s) => !s.gone)) {
        const list = out.get(share.node_id) ?? [];
        list.push({ email, share });
        out.set(share.node_id, list);
      }
    }
    for (const list of out.values()) list.sort((a, b) => a.email.localeCompare(b.email));
    return out;
  }, [trafficQ.data]);
  // This panel's own clients: `/clients` lists the nodes' rows too
  // (`node:<node>:<id>`), and counting those would make every node client
  // look local.
  const localEmails = useMemo(
    () => new Set((clientsQ.data ?? []).filter((c) => !c.id.startsWith('node:')).map((c) => c.email)),
    [clientsQ.data],
  );
  // Those node rows, per node and then per email.
  const nodeRows = useMemo(() => {
    const out = new Map<string, Map<string, Client[]>>();
    for (const c of clientsQ.data ?? []) {
      if (!c.id.startsWith('node:')) continue;
      const node = c.id.slice('node:'.length, c.id.indexOf(':', 'node:'.length));
      const byEmail = out.get(node) ?? new Map<string, Client[]>();
      byEmail.set(c.email, [...(byEmail.get(c.email) ?? []), c]);
      out.set(node, byEmail);
    }
    return out;
  }, [clientsQ.data]);
  // Tags come as `<tag> · <node>`; the list under a node drops its name.
  const inboundTags = useMemo(
    () => new Map((nodeInboundsQ.data ?? []).map((ib) => [ib.id, ib.tag])),
    [nodeInboundsQ.data],
  );
  const totals = useMemo(
    () => mergeNodeTraffic(statsQ.data ?? {}, trafficQ.data ?? {}),
    [statsQ.data, trafficQ.data],
  );

  const del = useMutation({
    mutationFn: async (id: string) => apiClient.delete(`/nodes/${id}`),
    onSuccess: () => {
      message.success(t('nodes.deleted'));
      void qc.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });
  const restart = useMutation({
    mutationFn: async (n: NodeView) =>
      apiClient.post(`/nodes/${n.id}/api/xray/restart`, undefined, { timeout: RESTART_TIMEOUT }),
    onSuccess: (_d, n) => {
      message.success(t('nodes.xray.restarted', { name: n.name }));
      void qc.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });

  if (page.blocked) return null;
  if (page.failed) return <LoadError state={page} />;

  const toggleClients = (id: string) => {
    const timer = foldTimers.current.get(id);
    if (timer !== undefined) {
      // Pressed again while folding: it unfolds back.
      window.clearTimeout(timer);
      foldTimers.current.delete(id);
      setFolding((f) => f.filter((k) => k !== id));
    } else if (!open.includes(id)) {
      setOpen((o) => [...o, id]);
    } else {
      setFolding((f) => [...f, id]);
      foldTimers.current.set(
        id,
        window.setTimeout(() => {
          foldTimers.current.delete(id);
          setFolding((f) => f.filter((k) => k !== id));
          setOpen((o) => o.filter((k) => k !== id));
        }, FOLD_MS),
      );
    }
  };
  const openXray = (n: NodeView) => {
    if (isMobile) {
      setSheet({ id: n.id, open: true, onXray: true });
      return;
    }
    setXrayFor((cur) => ({ id: n.id, seq: (cur?.seq ?? 0) + 1 }));
    setXrayOpen(true);
  };
  const onMenu = (n: NodeView, key: string) => {
    switch (key) {
      case 'inbounds':
        // The Inbounds page, narrowed to this node; it makes them there too.
        showInboundsOf(n.id);
        goTo('inbounds');
        break;
      // The pages that edit this panel's, switched to the node's.
      case 'outbounds':
        pointAt('outbounds', n.id, { then: () => goTo('outbounds') });
        break;
      case 'rules':
        pointAt('rules', n.id, { then: () => goTo('rules') });
        break;
      case 'xray-settings':
        pointAt('xray', n.id, { then: () => goTo('settings-xray') });
        break;
      case 'xray':
        openXray(n);
        break;
      case 'restart':
        modal.confirm({
          title: t('nodes.xray.restartConfirm', { name: n.name }),
          content: t('nodes.xray.restartBody'),
          okText: t('nodes.xray.restartOk'),
          cancelText: t('common.cancel'),
          // The outcome is told by the mutation; the dialog closes either way.
          onOk: () => restart.mutateAsync(n).catch(() => undefined),
        });
        break;
      case 'open':
        window.open(n.url, '_blank', 'noopener,noreferrer');
        break;
      case 'edit':
        setEditing(n);
        break;
      case 'delete':
        modal.confirm({
          title: t('nodes.deleteConfirm', { name: n.name }),
          okText: t('common.delete'),
          okType: 'danger',
          cancelText: t('common.cancel'),
          onOk: () => del.mutateAsync(n.id).catch(() => undefined),
        });
        break;
    }
  };
  const menuOf = (n: NodeView): MenuProps => {
    // What goes through the node's API needs the node answering.
    const reachable = n.status.state === 'online';
    const items: MenuProps['items'] = [
      {
        key: 'inbounds',
        icon: <CloudServerOutlined />,
        label: t('nodes.inboundsMenu'),
      },
      {
        key: 'outbounds',
        icon: <ApiOutlined />,
        label: t('nodes.outboundsMenu'),
        disabled: !reachable,
      },
      {
        key: 'rules',
        icon: <BranchesOutlined />,
        label: t('nodes.rulesMenu'),
        disabled: !reachable,
      },
      {
        key: 'xray-settings',
        icon: <SettingOutlined />,
        label: t('nodes.xraySettingsMenu'),
        disabled: !reachable,
      },
      {
        key: 'xray',
        icon: <CloudDownloadOutlined />,
        label: t('nodes.xray.menu'),
        disabled: !reachable,
      },
      {
        key: 'restart',
        icon: <ReloadOutlined />,
        label: t('nodes.xray.restart'),
        disabled: !reachable,
      },
      { key: 'open', icon: <ExportOutlined />, label: t('nodes.openPanel') },
      { type: 'divider' },
      { key: 'edit', icon: <EditOutlined />, label: t('common.edit') },
      { key: 'delete', icon: <DeleteOutlined />, label: t('common.delete'), danger: true },
    ];
    return { items, onClick: ({ key }) => onMenu(n, key) };
  };
  const stateColor = (s: NodeState) =>
    s === 'online' ? token.colorSuccess : s === 'unauthorized' ? token.colorWarning : token.colorError;
  const dash = <Typography.Text type="secondary">—</Typography.Text>;
  // The live row, so the dialog shows the version the node runs now.
  const xrayNode = xrayFor ? nodes.find((n) => n.id === xrayFor.id) : undefined;
  const sheetNode = sheet ? nodes.find((n) => n.id === sheet.id) : undefined;
  const sharesOf = (id: string) => byNode.get(id) ?? [];
  // A node's inbounds go by their tags alone: whose they are is plain from
  // where the list is.
  const tagsOf = (n: NodeView) => (id: string) => inboundTags.get(id)?.replace(` · ${n.name}`, '');

  const addButton = (
    <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing(null)}>
      {t('nodes.add')}
    </Button>
  );

  return (
    <div className="app-content-reveal">
      {isMobile && nodes.length > 0 && <NodesBar onAdd={() => setEditing(null)} />}
      <LoadStale state={page} />
      {!isMobile && nodes.length > 0 && (
        <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: 24 }}>
          {addButton}
        </div>
      )}

      {nodes.length === 0 ? (
        <Card variant="borderless">
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 12, padding: '32px 8px', textAlign: 'center' }}>
            <ClusterOutlined style={{ fontSize: 32, color: 'var(--accent)' }} />
            <Typography.Title level={4} style={{ margin: 0 }}>
              {t('nodes.emptyTitle')}
            </Typography.Title>
            <Typography.Text type="secondary" style={{ maxWidth: 460 }}>
              {t('nodes.emptyBody')}
            </Typography.Text>
            {addButton}
          </div>
        </Card>
      ) : isMobile ? (
        <NodeCards
          nodes={nodes}
          sharesOf={sharesOf}
          latest={latest}
          ownVersion={ownVersion}
          stateColor={stateColor}
          menuOf={menuOf}
          onOpen={(n) => setSheet({ id: n.id, open: true })}
          onXray={openXray}
        />
      ) : (
        <Table<NodeView>
          rowKey="id"
          dataSource={nodes}
          pagination={false}
          scroll={{ x: 'max-content' }}
          size="middle"
          expandable={{
            rowExpandable: (n) => (byNode.get(n.id)?.length ?? 0) > 0,
            expandedRowKeys: open,
            // Fixed, so the client list below can line up with the name.
            columnWidth: EXPAND_COLUMN,
            // The cell's padding moves inside the folding block, or the
            // block could never fold below it.
            expandedRowClassName: () => 'app-node-clients-row',
            // A bare plus that turns into a minus — antd's own sits in a ring.
            expandIcon: ({ expandable, record }) => {
              if (!expandable) return null;
              const shown = open.includes(record.id) && !folding.includes(record.id);
              return (
                <button
                  type="button"
                  className="app-node-expand"
                  aria-expanded={shown}
                  aria-label={t(shown ? 'nodes.hideClients' : 'nodes.showClients')}
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleClients(record.id);
                  }}
                >
                  <span className="app-node-expand-glyph" aria-hidden="true" />
                </button>
              );
            },
            expandedRowRender: (n) => (
              <div className={folding.includes(n.id) ? 'app-node-reveal is-folding' : 'app-node-reveal'}>
                <div className="app-node-reveal-inner">
                  <NodeClients
                    rows={byNode.get(n.id) ?? []}
                    nodeRows={nodeRows.get(n.id) ?? new Map()}
                    inboundTag={tagsOf(n)}
                    totals={totals}
                    localEmails={localEmails}
                    // Each client's dot under the node's: past the expand
                    // column and the name cell's 8 px inset.
                    padding={`12px 16px 14px ${EXPAND_COLUMN + 8}px`}
                  />
                </div>
              </div>
            ),
          }}
          columns={[
            {
              title: t('nodes.node'),
              key: 'node',
              width: NODE_COLUMNS.node,
              render: (_, n) => {
                const info = n.status.info;
                const about = [
                  n.url,
                  info &&
                    t('nodes.inboundsCount', {
                      enabled: info.inbounds_enabled,
                      total: info.inbounds_total,
                    }),
                ].filter((line): line is string => Boolean(line));
                return (
                  <div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 7, whiteSpace: 'nowrap' }}>
                      <Dot color={stateColor(n.status.state)} label={t(`nodes.state.${n.status.state}`)} />
                      <Typography.Text style={{ fontWeight: 500 }}>{n.name}</Typography.Text>
                      {n.status.state === 'online' ? (
                        n.status.latency_ms != null && (
                          <Typography.Text type="secondary" style={{ fontSize: 11 }}>
                            {n.status.latency_ms} ms
                          </Typography.Text>
                        )
                      ) : (
                        <Tooltip title={n.status.detail}>
                          <span style={{ fontSize: 11, color: stateColor(n.status.state) }}>
                            {t(`nodes.state.${n.status.state}`)}
                          </span>
                        </Tooltip>
                      )}
                    </div>
                    <Tooltip title={about.map((line) => <div key={line}>{line}</div>)}>
                      <Typography.Text
                        type="secondary"
                        style={{ display: 'block', marginLeft: 15, fontSize: 11, fontFamily: 'var(--font-mono)' }}
                      >
                        {n.url.replace(/^https?:\/\//, '')}
                      </Typography.Text>
                    </Tooltip>
                  </div>
                );
              },
            },
            {
              title: 'Xray',
              key: 'xray',
              width: NODE_COLUMNS.xray,
              render: (_, n) => {
                const info = n.status.info;
                if (!info) return dash;
                const ahead = xrayAhead(n, latest);
                return (
                  <div style={{ whiteSpace: 'nowrap' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
                      <span style={info.xray_running ? undefined : { color: token.colorTextTertiary }}>
                        {info.xray_version ?? '?'}
                      </span>
                      {!info.xray_running ? (
                        <Pill fg={token.colorWarningText} bg={token.colorWarningBg}>
                          {t('nodes.xrayStopped')}
                        </Pill>
                      ) : (
                        ahead !== null &&
                        ahead <= 0 && (
                          <Tooltip title={t('nodes.xray.upToDate')}>
                            <CheckOutlined style={{ color: token.colorSuccess, fontSize: 12 }} />
                          </Tooltip>
                        )
                      )}
                    </div>
                    {ahead !== null && ahead > 0 && (
                      <Tooltip title={t('nodes.xray.updateAvailable', { tag: latest })}>
                        <button type="button" className="app-node-update" onClick={() => openXray(n)}>
                          ↑ {latest}
                        </button>
                      </Tooltip>
                    )}
                  </div>
                );
              },
            },
            {
              title: t('nodes.panelColumn'),
              key: 'panel',
              width: NODE_COLUMNS.panel,
              render: (_, n) => {
                const info = n.status.info;
                if (!info) return dash;
                // A panel from before the field says nothing: that is itself
                // worth saying, it is too old for what this one sends it.
                if (!info.panel_version) {
                  return (
                    <Tooltip title={t('nodes.panelVersionUnknown')}>
                      <span style={{ fontSize: 12, color: token.colorWarningText }}>?</span>
                    </Tooltip>
                  );
                }
                const differs = ownVersion != null && info.panel_version !== ownVersion;
                return (
                  <Tooltip
                    title={
                      differs
                        ? t('nodes.panelVersionDiffers', { version: ownVersion })
                        : t('nodes.panelVersionSame')
                    }
                  >
                    <span
                      style={{
                        fontSize: 12,
                        whiteSpace: 'nowrap',
                        color: differs ? token.colorWarningText : undefined,
                      }}
                    >
                      v{info.panel_version}
                    </span>
                  </Tooltip>
                );
              },
            },
            {
              title: t('nodes.load'),
              key: 'load',
              width: NODE_COLUMNS.load,
              render: (_, n) => {
                const info = n.status.info;
                if (!info) return dash;
                const { cpu, ram, disk } = loadOf(info);
                const label = { fontSize: 10, lineHeight: 1, color: token.colorTextTertiary };
                return (
                  <Tooltip
                    title={
                      <>
                        CPU {cpu}%
                        <br />
                        RAM {fmtBytes(info.memory_used_bytes)} / {fmtBytes(info.memory_total_bytes)}
                        {disk != null && (
                          <>
                            <br />
                            Disk {fmtBytes(info.disk_used_bytes)} / {fmtBytes(info.disk_total_bytes)}
                          </>
                        )}
                      </>
                    }
                  >
                    <div
                      style={{
                        display: 'grid',
                        gridTemplateColumns: 'auto 1fr',
                        alignItems: 'center',
                        gap: '5px 8px',
                        width: 128,
                      }}
                    >
                      <span style={label}>CPU</span>
                      <LoadBar pct={cpu} color={token.colorPrimary} />
                      <span style={label}>RAM</span>
                      <LoadBar pct={ram} color={MEMORY_COLOR} />
                      {disk != null && (
                        <>
                          <span style={label}>Disk</span>
                          <LoadBar pct={disk} color={DISK_COLOR} />
                        </>
                      )}
                    </div>
                  </Tooltip>
                );
              },
            },
            {
              title: t('nodes.clients'),
              key: 'clients',
              width: NODE_COLUMNS.clients,
              render: (_, n) => {
                const online = onlineCount(byNode.get(n.id) ?? []);
                return (
                  <Tooltip title={t('nodes.clientsOnline', { online, total: n.traffic.clients })}>
                    <span style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {online}{' '}
                      <span style={{ color: token.colorTextTertiary }}>/ {n.traffic.clients}</span>
                    </span>
                  </Tooltip>
                );
              },
            },
            {
              title: t('nodes.traffic'),
              key: 'traffic',
              width: NODE_COLUMNS.traffic,
              render: (_, n) => {
                if (!n.traffic.updated_at) {
                  return (
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      {t('nodes.trafficNotRead')}
                    </Typography.Text>
                  );
                }
                const live = isMoving(byNode.get(n.id) ?? []);
                // The arrows take the live blue of the Clients page's traffic bar.
                const arrow = live ? { color: TRAFFIC_LIVE } : undefined;
                return (
                  <Tooltip
                    title={t('nodes.trafficReadAt', { time: readAt(n.traffic.updated_at) })}
                  >
                    <Typography.Text type="secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      <span style={arrow}>↑</span> {fmtBytes(n.traffic.uplink_total)}
                      {'  '}
                      <span style={arrow}>↓</span> {fmtBytes(n.traffic.downlink_total)}
                    </Typography.Text>
                  </Tooltip>
                );
              },
            },
            {
              // No width: what a wide screen leaves over gathers here, before
              // the menu at the row's end, not between the figures.
              title: '',
              key: 'actions',
              align: 'right',
              render: (_, n) => {
                return (
                  <Dropdown
                    trigger={['click']}
                    placement="bottomRight"
                    menu={menuOf(n)}
                  >
                    <Button type="text" size="small" icon={<MoreOutlined />} aria-label={t('nodes.actions')} />
                  </Dropdown>
                );
              },
            },
          ]}
        />
      )}

      {isMobile && sheet && sheetNode && (
        <NodeSheet
          node={sheetNode}
          open={sheet.open}
          onXray={sheet.onXray}
          onClose={() => setSheet({ ...sheet, open: false })}
          shares={sharesOf(sheetNode.id)}
          nodeRows={nodeRows.get(sheetNode.id) ?? new Map()}
          inboundTag={tagsOf(sheetNode)}
          totals={totals}
          localEmails={localEmails}
          latest={latest}
          ownVersion={ownVersion}
          stateColor={stateColor}
          onAction={(key) => onMenu(sheetNode, key)}
        />
      )}

      <NodeFormModal editing={editing} onClose={() => setEditing(undefined)} />
      {!isMobile && xrayFor && xrayNode && (
        <XrayUpdatesModal
          key={`${xrayFor.id}:${xrayFor.seq}`}
          open={xrayOpen}
          onClose={() => setXrayOpen(false)}
          currentVersion={xrayNode.status.info?.xray_version ?? null}
          node={{ id: xrayNode.id, name: xrayNode.name }}
        />
      )}
    </div>
  );
}

/** The nested table's columns: client, inbounds, traffic, expiry, rate now,
 *  and a last empty one. Every row is its own grid on this template, so the
 *  columns line up. Each is as wide as what it shows, at most; what a wide
 *  screen leaves over goes to the empty one at the end. Columns that grew
 *  with the screen pulled a client's figures apart and drew a traffic bar
 *  half its width, beside load bars of 100 px. */
const CLIENT_COLUMNS =
  'minmax(140px, 220px) minmax(180px, 420px) 150px 90px 160px minmax(0, 1fr)';
/** What the columns need at least, gaps (5 × 12) included: a narrower row
 *  scrolls sideways, its lines drawn the whole way. */
const CLIENT_MIN_WIDTH = 140 + 180 + 150 + 90 + 160 + 5 * 12;
/** A node's clients, under its row, as a small table of their own: whether
 *  each is on now, the inbounds it has there, its traffic against its limit,
 *  when it runs out, and what it moves right now. A client only the node
 *  knows is marked: it shows nowhere else on this panel. */
function NodeClients({
  rows,
  nodeRows,
  inboundTag,
  totals,
  localEmails,
  padding,
}: {
  rows: NodeShares;
  /** The node's client rows of each email. */
  nodeRows: Map<string, Client[]>;
  inboundTag: (id: string) => string | undefined;
  /** Each email's traffic on every server, which its limit is held to. */
  totals: TrafficSnapshotMap;
  localEmails: Set<string>;
  padding: string;
}) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const { shown, paged, pager } = useClientPages(rows);
  const head = { fontSize: 11, color: token.colorTextTertiary };
  const muted = { fontSize: 11, color: token.colorTextTertiary };
  return (
    // Zero width with a full-width floor: the list takes the row as wide as the
    // table is, and never makes the table wider. Without it a client with many
    // long inbound tags stretched the whole table past the screen, every node
    // column with it. What does not fit scrolls sideways, the pager below stays.
    <div style={{ width: 0, minWidth: '100%', padding }}>
      <div style={{ overflowX: 'auto' }}>
        <div style={{ minWidth: CLIENT_MIN_WIDTH, fontSize: 12 }}>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: CLIENT_COLUMNS,
              gap: 12,
              padding: '0 0 8px',
              borderBottom: `1px solid ${token.colorBorderSecondary}`,
            }}
          >
            <span style={head}>{t('nodes.list.client')}</span>
            <span style={head}>{t('nodes.list.inbounds')}</span>
            <span style={head}>{t('nodes.list.traffic')}</span>
            <span style={head}>{t('nodes.list.expires')}</span>
            <span style={head}>{t('nodes.list.now')}</span>
          </div>
          {shown.map(({ email, share }, i) => {
            const { terms, here, total, pct, expires, moving } = clientFigures(
              email,
              share,
              nodeRows.get(email) ?? [],
              inboundTag,
              totals,
            );
            const fill = pct >= 100 ? token.colorError : pct >= 80 ? token.colorWarning : token.colorPrimary;
            return (
              <div
                key={email}
                className="app-node-client"
                style={
                  {
                    display: 'grid',
                    gridTemplateColumns: CLIENT_COLUMNS,
                    gap: 12,
                    alignItems: 'center',
                    padding: '9px 0',
                    borderBottom:
                      i < shown.length - 1 ? `1px solid ${token.colorFillSecondary}` : undefined,
                    // One after another as the list opens; a long list stops
                    // waiting after the first dozen.
                    '--i': Math.min(i, 12),
                  } as CSSProperties
                }
              >
                <span style={{ display: 'flex', alignItems: 'center', gap: 7, minWidth: 0 }}>
                  <Dot
                    color={share.online ? token.colorSuccess : 'var(--text-3)'}
                    label={share.online ? t('clients.statusOnline') : t('clients.statusOffline')}
                  />
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {email}
                  </span>
                  {!localEmails.has(email) && (
                    <Tooltip title={t('nodes.onlyOnNode')}>
                      <span>
                        <Pill fg={token.colorWarningText} bg={token.colorWarningBg}>
                          {t('nodes.onlyOnNodeShort')}
                        </Pill>
                      </span>
                    </Tooltip>
                  )}
                </span>

                <InboundChips tags={terms.inbounds} />

                <Tooltip
                  title={
                    <>
                      {t('nodes.list.here', {
                        up: fmtBytes(share.uplink_total),
                        down: fmtBytes(share.downlink_total),
                      })}
                      {terms.limit != null && (
                        <>
                          <br />
                          {t('nodes.list.limitEverywhere')}
                        </>
                      )}
                    </>
                  }
                >
                  <span
                    style={{
                      minWidth: 0,
                      // As tall as a cell with the bar either way, so every row
                      // is the same height.
                      minHeight: 27,
                      display: 'flex',
                      flexDirection: 'column',
                      justifyContent: 'center',
                    }}
                  >
                    {/* Only a limit has a bar: an empty one would read as 0% of something. */}
                    {terms.limit != null && (
                      <div
                        style={{
                          height: 4,
                          borderRadius: 2,
                          overflow: 'hidden',
                          background: token.colorFillSecondary,
                          marginBottom: 4,
                        }}
                      >
                        <div
                          style={{
                            width: `${pct}%`,
                            height: '100%',
                            borderRadius: 2,
                            background: fill,
                            transition: 'width 0.3s',
                          }}
                        />
                      </div>
                    )}
                    <span style={{ ...muted, whiteSpace: 'nowrap' }}>
                      {terms.limit != null
                        ? `${fmtBytes(total)} / ${fmtBytes(terms.limit)}`
                        : `${fmtBytes(here)} · ${t('nodes.list.noLimit')}`}
                    </span>
                  </span>
                </Tooltip>

                <span>
                  {terms.off ? (
                    <OffPill reason={terms.off} />
                  ) : expires ? (
                    <Tooltip title={expires.full}>
                      <span style={{ color: expires.soon ? token.colorWarningText : undefined }}>
                        {expires.short}
                      </span>
                    </Tooltip>
                  ) : (
                    <span style={{ color: token.colorTextTertiary }}>—</span>
                  )}
                </span>

                <span style={{ whiteSpace: 'nowrap', color: moving ? TRAFFIC_LIVE : token.colorTextTertiary }}>
                  {moving ? (
                    <>
                      {share.uplink_bps > 0 && `↑ ${fmtBytes(share.uplink_bps)}/s`}
                      {share.uplink_bps > 0 && share.downlink_bps > 0 && '  '}
                      {share.downlink_bps > 0 && `↓ ${fmtBytes(share.downlink_bps)}/s`}
                    </>
                  ) : (
                    '—'
                  )}
                </span>
              </div>
            );
          })}
        </div>
      </div>
      {/* As the Clients tab pages its table. The list is as wide as the node
          table and scrolls with it, so the pager holds to the right edge of
          what is in view rather than the table's own. */}
      {paged && (
        <Pagination
          {...pager}
          showSizeChanger
          style={{ width: 'fit-content', margin: '12px 0 0 auto', position: 'sticky', right: 16 }}
        />
      )}
    </div>
  );
}

interface FormValues {
  name: string;
  url: string;
  api_key: string;
  insecure_tls: boolean;
}

/** Add or edit. Saving waits for the node to answer with the key — the backend
 *  refuses a node it cannot reach, so a typo surfaces here. */
function NodeFormModal({
  editing,
  onClose,
}: {
  editing: NodeView | null | undefined;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [form] = Form.useForm<FormValues>();
  // What the modal shows, held through its closing animation: `editing` turns
  // `undefined` the moment it starts to close, and reading it directly flipped
  // the title and button to "add" for the last few frames of an edit.
  const [shown, setShown] = useState<NodeView | null>(null);
  if (editing !== undefined && editing !== shown) setShown(editing);
  const node = editing === undefined ? shown : editing;
  const isEdit = node != null;
  const close = () => {
    save.reset();
    onClose();
  };

  const save = useMutation({
    mutationFn: async (v: FormValues) => {
      if (node) {
        const body: NodeUpdate = {
          name: v.name,
          url: v.url,
          insecure_tls: v.insecure_tls,
          // Blank = keep the stored key; the form never shows it.
          ...(v.api_key.trim() ? { api_key: v.api_key } : {}),
        };
        return (await apiClient.patch<NodeView>(`/nodes/${node.id}`, body, { timeout: SAVE_TIMEOUT })).data;
      }
      const body: NodeCreate = v;
      return (await apiClient.post<NodeView>('/nodes', body, { timeout: SAVE_TIMEOUT })).data;
    },
    onSuccess: (n) => {
      message.success(t(isEdit ? 'nodes.saved' : 'nodes.added', { name: n.name }));
      void qc.invalidateQueries({ queryKey: ['nodes'] });
      close();
    },
  });

  return (
    <Modal
      open={editing !== undefined}
      title={t(isEdit ? 'nodes.editTitle' : 'nodes.addTitle')}
      onCancel={close}
      onOk={() => form.submit()}
      okText={t(isEdit ? 'common.save' : 'nodes.add')}
      cancelText={t('common.cancel')}
      okButtonProps={{ loading: save.isPending }}
      // The form mounts afresh on every open, so its initial values are the
      // node's from the first frame — filling them in after the open
      // animation left the fields visibly empty while it played.
      destroyOnHidden
    >
      <Form<FormValues>
        form={form}
        layout="vertical"
        requiredMark={false}
        onFinish={(v) => save.mutate(v)}
        initialValues={{
          name: node?.name ?? '',
          url: node?.url ?? '',
          api_key: '',
          insecure_tls: node?.insecure_tls ?? false,
        }}
        style={{ marginTop: 16 }}
      >
        <Form.Item
          name="name"
          label={t('nodes.name')}
          rules={[{ required: true, whitespace: true, message: t('nodes.nameRequired') }]}
        >
          <Input placeholder={t('nodes.namePlaceholder')} maxLength={64} />
        </Form.Item>
        <Form.Item
          name="url"
          label={t('nodes.url')}
          tooltip={t('nodes.urlHint')}
          rules={[{ required: true, whitespace: true, message: t('nodes.urlRequired') }]}
        >
          <Input placeholder="http://203.0.113.5:8080" style={{ fontFamily: 'var(--font-mono)' }} />
        </Form.Item>
        <Form.Item
          name="api_key"
          label={t('nodes.key')}
          tooltip={t('nodes.keyHint')}
          rules={isEdit ? [] : [{ required: true, whitespace: true, message: t('nodes.keyRequired') }]}
        >
          <Input.Password
            placeholder={isEdit ? t('nodes.keyKeep') : 'rxn_…'}
            autoComplete="off"
            style={{ fontFamily: 'var(--font-mono)' }}
          />
        </Form.Item>
        <Form.Item
          name="insecure_tls"
          label={t('nodes.insecure')}
          tooltip={t('nodes.insecureHint')}
          valuePropName="checked"
          style={{ marginBottom: 0 }}
        >
          <Switch size="small" />
        </Form.Item>
      </Form>
      {save.isError && (
        <Typography.Paragraph type="danger" style={{ marginTop: 16, marginBottom: 0 }}>
          {apiErrorMessage(save.error) ?? t('common.error')}
        </Typography.Paragraph>
      )}
    </Modal>
  );
}
