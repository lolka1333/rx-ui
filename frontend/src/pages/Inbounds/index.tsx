//! Inbounds page — the table of configured inbounds plus the create/edit
//! modal. The form-side logic lives in `./InboundForm`; this file owns
//! the table, the modal shell, and the per-row toggle/delete mutations.
//!
//! The nodes' inbounds are listed beside this panel's own, and made, edited
//! and deleted from here the same way: each call goes to the node's own API
//! through this panel (`/nodes/<id>/api/…`), with the node's own id and tag.

import {
  App,
  Button,
  Form,
  Grid,
  Modal,
  Popconfirm,
  Select,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  theme,
} from 'antd';
import {
  CloudOutlined,
  ClusterOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { ApiScopeContext, scopeFor } from '@/api/scope';
import { ServerSwitch } from '@/components/ServerScope';
import { useLoadState } from '@/api/loadState';
import { LoadError, LoadStale } from '@/components/LoadState';
import { useClientsFilter } from '@/stores/clientsFilter';
import { ALL_SERVERS, THIS_SERVER, useInboundsFilter } from '@/stores/inboundsFilter';
import { useNav } from '@/stores/nav';
import type { Client, Inbound, InboundTraffic, NodeView } from '@/api/types';
import { MaskMissingTag } from '@/components/MaskMissingTag';
import { TrafficCell } from '@/components/TrafficCell';
import { fmtBytes } from '@/lib/format';
import { InboundForm } from './InboundForm';
import { formToCreate, formToUpdate } from './form/adapters';
import type { FormValues } from './form/types';
import { PROTOCOL_COLOR, TRANSPORT_LABEL, vlessFlow } from './helpers';

interface InboundRowTraffic {
  up: number;
  down: number;
  /** True when ANY client on this inbound is moving bytes right now. */
  live: boolean;
}

/** A node's inbound as `/nodes/inbounds` lists it: the id composite
 *  (`node:<node>:<id>`), the tag naming the node, the node's own tag beside. */
type ListedNodeInbound = Inbound & { node_id: string; node_name: string; tag_on_node: string };

/** A row of the table: this panel's inbound as it is, or a node's with the id
 *  and tag the node itself knows it by (what its API takes) and the node.
 *  `key` is unique across servers: the id here, the composite id there — what
 *  client rows name their inbound by. */
type Row = Inbound & { key: string; node?: { id: string; name: string } };

/** Where a row's own calls go. */
const apiBase = (row: { node?: { id: string } } | null) =>
  row?.node ? `/nodes/${row.node.id}/api` : '';

export function Inbounds() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  // Only poll while this tab is visible — it stays mounted (display:none) on
  // other tabs, so gating keeps it from hitting the API in the background and
  // draining a phone for stats nobody is watching.
  const isActive = useNav((s) => s.current === 'inbounds');
  const screens = Grid.useBreakpoint();
  const { token } = theme.useToken();
  const isMobile = !screens.md;
  const [editOpen, setEditOpen] = useState(false);
  const [editing, setEditing] = useState<Row | null>(null);
  /** Where a new inbound is made: this panel, or a node (its id). */
  const [createOn, setCreateOn] = useState<string>(THIS_SERVER);
  const [form] = Form.useForm<FormValues>();

  const inboundsQ = useQuery<Inbound[]>({
    queryKey: ['inbounds'],
    queryFn: async () => (await apiClient.get<Inbound[]>('/inbounds')).data,
  });
  const { data } = inboundsQ;
  // Memoised so the `?? []` fallback keeps a stable identity across renders —
  // `trafficByInbound` (and the client-count map) depend on it, and a fresh
  // array each render would defeat their memoisation.
  const inbounds = useMemo(() => data ?? [], [data]);

  // The nodes' inbounds as the poller last read them (and re-read after every
  // change made through here). Same cache as the Clients page's picker.
  const nodeInboundsQ = useQuery<ListedNodeInbound[]>({
    queryKey: ['nodes-inbounds'],
    queryFn: async () => (await apiClient.get<ListedNodeInbound[]>('/nodes/inbounds')).data,
    refetchInterval: isActive ? 15_000 : false,
  });
  // The nodes themselves: a node with no inbounds yet is still one to make
  // one on, and one that is down is no place to. Not listened to while hidden:
  // the server switch of other pages polls this list, and each answer (new
  // latencies) would re-render the whole table unseen.
  const nodesQ = useQuery<NodeView[]>({
    queryKey: ['nodes'],
    queryFn: async () => (await apiClient.get<NodeView[]>('/nodes')).data,
    enabled: isActive,
    subscribed: isActive,
    staleTime: 30_000,
  });
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data]);
  const nodeOnline = useCallback(
    (id: string) => {
      const n = nodes.find((x) => x.id === id);
      return n ? n.status.state === 'online' : undefined;
    },
    [nodes],
  );

  // This panel's first, then each node's under its name.
  const rows = useMemo((): Row[] => {
    const remote = (nodeInboundsQ.data ?? []).map(
      ({ node_id, node_name, tag_on_node, ...ib }): Row => ({
        ...ib,
        key: ib.id,
        id: ib.id.slice(`node:${node_id}:`.length),
        tag: tag_on_node,
        node: { id: node_id, name: node_name },
      }),
    );
    remote.sort(
      (a, b) =>
        (a.node?.name ?? '').localeCompare(b.node?.name ?? '') || a.tag.localeCompare(b.tag),
    );
    return [...inbounds.map((ib): Row => ({ ...ib, key: ib.id })), ...remote];
  }, [inbounds, nodeInboundsQ.data]);

  // Whose inbounds are shown. The choice is offered once there is a node; one
  // removed meanwhile falls back to all.
  const serverFilter = useInboundsFilter((s) => s.server);
  const setServerFilter = useInboundsFilter((s) => s.setServer);
  const servers = useMemo(() => {
    const m = new Map<string, string>();
    for (const n of nodes) m.set(n.id, n.name);
    for (const r of rows) if (r.node && !m.has(r.node.id)) m.set(r.node.id, r.node.name);
    return [...m].map(([id, name]) => ({ id, name }));
  }, [nodes, rows]);
  const server =
    serverFilter === THIS_SERVER || servers.some((s) => s.id === serverFilter)
      ? serverFilter
      : ALL_SERVERS;
  // With their state where the node is known, for the switch's list.
  const switchNodes = useMemo(
    () => servers.map((s) => nodes.find((n) => n.id === s.id) ?? s),
    [servers, nodes],
  );
  const visible = useMemo(
    () =>
      server === ALL_SERVERS
        ? rows
        : rows.filter((r) => (server === THIS_SERVER ? !r.node : r.node?.id === server)),
    [rows, server],
  );

  // Lightweight cross-inbound client count for the "Клиенты" column. One
  // query that returns every client (no filter), grouped in-memory by
  // inbound_id. Cheaper than per-row queries — the Clients page uses the
  // same endpoint, so this cache hit is shared between tabs.
  const clientsQ = useQuery<Client[]>({
    queryKey: ['clients-global', null],
    queryFn: async () => (await apiClient.get<Client[]>('/clients')).data,
  });
  const { data: allClients = [] } = clientsQ;
  const clientCountByInbound = useMemo(() => {
    const m = new Map<string, number>();
    for (const c of allClients) m.set(c.inbound_id, (m.get(c.inbound_id) ?? 0) + 1);
    return m;
  }, [allClients]);

  // Accurate per-inbound lifetime totals, keyed by inbound tag. With
  // `statsInbound` on, xray counts bytes per inbound (`inbound>>>{tag}`); the
  // backend `inbound_traffic` poller persists them across restarts. This is the
  // real per-inbound split — a client shared across inbounds no longer dumps its
  // whole per-email total onto a single one (the old front-end approximation).
  const statsQ = useQuery<Record<string, InboundTraffic>>({
    queryKey: ['inbounds-stats'],
    queryFn: async () =>
      (await apiClient.get<Record<string, InboundTraffic>>('/inbounds/stats')).data,
    refetchInterval: isActive ? 5_000 : false,
    staleTime: 4_000,
  });
  const { data: inboundStats = {} } = statsQ;

  // Each node's per-inbound counters, from the node itself (keyed by its own
  // tags). Not part of the page's load state: a node that does not answer
  // leaves its rows at "—", nothing else.
  const nodeIdsWithRows = useMemo(
    () => [...new Set(rows.flatMap((r) => (r.node ? [r.node.id] : [])))],
    [rows],
  );
  const nodeStats = useQueries({
    queries: nodeIdsWithRows.map((id) => ({
      queryKey: ['node-inbounds-stats', id],
      queryFn: async () =>
        (
          await apiClient.get<Record<string, InboundTraffic>>(`/nodes/${id}/api/inbounds/stats`)
        ).data,
      enabled: isActive && nodeOnline(id) !== false,
      refetchInterval: isActive ? 5_000 : (false as const),
      staleTime: 4_000,
      retry: false,
    })),
  });

  // Only the inbound list gates the page. The client count and the traffic poll
  // decorate it: losing either is worth a stale banner, but hiding every inbound
  // because a stats poll 5xx'd would be trading a wrong number for a blank page.
  const page = useLoadState([inboundsQ], [clientsQ, statsQ]);
  // Inbounds don't have quotas of their own — caps live on clients. The cell
  // shows the aggregate ↑/↓ that flowed through the inbound (xray's per-inbound
  // counters); the bar underneath stays empty (no quota semantics) and only
  // takes the live-blue overlay when bytes are moving through the inbound.
  const trafficByInbound = useMemo(() => {
    const m = new Map<string, InboundRowTraffic>();
    // `inbounds` here are this panel's; the nodes' are added below.
    // Accurate per-inbound counters, mapped tag -> row. Only inbounds that have
    // moved bytes get a row (the poller inserts on non-zero delta), so a
    // never-used inbound stays absent here and renders "—". `live` rides on the
    // same per-inbound signal (the poller's last-tick deltas), so the glow lands
    // on the inbound actually moving bytes — a client that hops between inbounds
    // lights up the one it's on now, not the first one its email ever joined.
    for (const inb of inbounds) {
      const s = inboundStats[inb.tag];
      if (s) m.set(inb.id, { up: s.uplink, down: s.downlink, live: s.live });
    }
    return m;
  }, [inbounds, inboundStats]);
  const trafficOf = (r: Row): InboundRowTraffic | undefined => {
    if (!r.node) return trafficByInbound.get(r.id);
    const s = nodeStats[nodeIdsWithRows.indexOf(r.node.id)]?.data?.[r.tag];
    return s && { up: s.uplink, down: s.downlink, live: s.live };
  };

  // Wired to the Clients page navigation when the operator clicks the
  // "N клиентов" badge. Filter store carries the inbound_id across the
  // page switch so the Clients page lands pre-filtered.
  const setInboundIdFilter = useClientsFilter((s) => s.setInboundId);
  const setCurrentPage = useNav((s) => s.setCurrent);

  const toggle = useMutation({
    mutationFn: async ({ row, enabled }: { row: Row; enabled: boolean }) =>
      apiClient.patch(`${apiBase(row)}/inbounds/${row.id}`, { enabled }),
    // Optimistic update — without it the Switch shows antd's `loading`
    // overlay (a prohibition icon ⊘) while the PATCH round-trips,
    // which looks like a denied/forbidden state. Mutate the cache
    // synchronously so the toggle flips in the UI immediately;
    // `onError` rolls it back if the backend rejected.
    // A node's row sits in the nodes' list, under its composite id.
    onMutate: ({ row, enabled }) => {
      const queryKey = [row.node ? 'nodes-inbounds' : 'inbounds'];
      const snapshots = qc.getQueriesData<Inbound[]>({ queryKey });
      qc.setQueriesData<Inbound[]>({ queryKey }, (old) =>
        old?.map((i) => (i.id === row.key ? { ...i, enabled } : i)),
      );
      return { snapshots };
    },
    onError: (err: unknown, _vars, ctx) => {
      if (ctx?.snapshots) {
        for (const [key, data] of ctx.snapshots) qc.setQueryData(key, data);
      }
      message.error(apiErrorMessage(err) ?? t('inbounds.saveError'));
    },
    onSettled: (_data, _err, { row }) =>
      qc.invalidateQueries({ queryKey: [row.node ? 'nodes-inbounds' : 'inbounds'] }),
  });

  const del = useMutation({
    mutationFn: async (row: Row) => apiClient.delete(`${apiBase(row)}/inbounds/${row.id}`),
    onSuccess: (_data, row) => {
      qc.invalidateQueries({ queryKey: [row.node ? 'nodes-inbounds' : 'inbounds'] });
      // Its clients went with it.
      qc.invalidateQueries({ queryKey: ['clients-global'] });
      message.success(t('inbounds.deleted'));
    },
    onError: (err: unknown) => {
      message.error(apiErrorMessage(err) ?? t('inbounds.saveError'));
    },
  });

  const save = useMutation({
    mutationFn: async (values: FormValues) => {
      // The flat form values get projected through `formToCreate` /
      // `formToUpdate` so the backend sees the typed layer shape.
      if (editing) {
        return apiClient.patch<Inbound>(
          `${apiBase(editing)}/inbounds/${editing.id}`,
          formToUpdate(values),
        );
      }
      const on = createOn === THIS_SERVER ? null : { node: { id: createOn } };
      return apiClient.post<Inbound>(`${apiBase(on)}/inbounds`, formToCreate(values));
    },
    onSuccess: () => {
      const onNode = editing ? Boolean(editing.node) : createOn !== THIS_SERVER;
      qc.invalidateQueries({ queryKey: [onNode ? 'nodes-inbounds' : 'inbounds'] });
      setEditOpen(false);
      setEditing(null);
      form.resetFields();
      message.success(editing ? t('inbounds.saved') : t('inbounds.created'));
    },
    onError: (err: unknown) => {
      message.error(apiErrorMessage(err) ?? t('inbounds.saveError'));
    },
  });

  // Stable so the memoised <InboundForm> can skip background-poll re-renders
  // (see InboundForm). Antd's onFinish only delivers values for currently-
  // mounted Form.Items; the Reality/XHTTP tabs and the collapsed Sniffing
  // panel are lazy-mounted, so we pull the whole store with
  // getFieldsValue(true) instead — including arrays like xhttp_headers and
  // initialValues for never-mounted fields.
  const handleFinish = useCallback(() => {
    save.mutate(form.getFieldsValue(true) as FormValues);
  }, [save, form]);
  // A key rotation answers with the inbound as its server has it: the row's
  // place (which node, the key across servers) is kept.
  const handleEditingChange = useCallback((next: Inbound) => {
    setEditing((prev) => (prev ? { ...next, key: prev.key, node: prev.node } : null));
  }, []);

  // The server the open form is for, for what the form asks of its server by
  // itself (which masks its build runs; see `@/api/scope`).
  const formNodeId = editing ? editing.node?.id : createOn === THIS_SERVER ? undefined : createOn;
  const formNodeName = editing
    ? editing.node?.name
    : servers.find((s) => s.id === createOn)?.name;
  const formScope = useMemo(
    () =>
      scopeFor(formNodeId === undefined ? null : { id: formNodeId, name: formNodeName ?? '' }),
    [formNodeId, formNodeName],
  );

  // The form's `initialValues` are read once on mount. To switch between
  // create-defaults and edit-record-values we re-mount the form via a `key`
  // that changes when we open it for a different inbound (or for a new one).
  // Without re-mount, Antd Select children mounted before `setFieldsValue`
  // ran would never see the value, leaving fingerprint/xhttp_mode empty.
  const [formKey, setFormKey] = useState(0);

  const openCreate = () => {
    setEditing(null);
    // On the server the list is narrowed to, if it is one.
    setCreateOn(server === ALL_SERVERS ? THIS_SERVER : server);
    setFormKey((k) => k + 1);
    setEditOpen(true);
  };

  const openEdit = (record: Row) => {
    setEditing(record);
    setFormKey((k) => k + 1);
    setEditOpen(true);
  };

  // `!data` used to cover both of these, which is why a dead backend rendered
  // an empty page instead of saying so: no table, no "Add inbound" button, not
  // even the empty-state illustration — that one only shows for a list that
  // really is empty.
  if (page.blocked) {
    return null;
  }
  if (page.failed) {
    return <LoadError state={page} />;
  }

  return (
    <div className="app-content-reveal">
      <LoadStale state={page} />
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'flex-end',
          flexWrap: 'wrap',
          gap: 12,
          marginBottom: 24,
        }}
      >
        {servers.length > 0 && (
          <ServerSwitch
            mode="filter"
            nodes={switchNodes}
            value={server}
            onPick={setServerFilter}
          />
        )}
        <Button type="primary" icon={<PlusOutlined />} onClick={openCreate}>
          {t('inbounds.addInbound')}
        </Button>
      </div>

      <Table<Row>
        rowKey="key"
        dataSource={visible}
        pagination={false}
        scroll={{ x: 'max-content' }}
        size={isMobile ? 'small' : 'middle'}
        columns={[
          {
            title: '',
            key: 'enabled',
            width: 60,
            render: (_, r) => (
              <Switch
                size="small"
                checked={r.enabled}
                onChange={(v) => toggle.mutate({ row: r, enabled: v })}
              />
            ),
          },
          {
            title: t('inbounds.tag'),
            dataIndex: 'tag',
            render: (v: string, r) => (
              <span style={{ display: 'inline-flex', alignItems: 'baseline', gap: 8 }}>
                <Typography.Text strong>{v}</Typography.Text>
                {/* Whose it is, unless the list is narrowed to one server. */}
                {r.node && server === ALL_SERVERS && (
                  <Tooltip
                    title={
                      nodeOnline(r.node.id) === false
                        ? t('inbounds.onNodeDown', { name: r.node.name })
                        : t('inbounds.onNode', { name: r.node.name })
                    }
                  >
                    <span
                      style={{
                        fontSize: 12,
                        whiteSpace: 'nowrap',
                        color:
                          nodeOnline(r.node.id) === false
                            ? token.colorWarningText
                            : token.colorTextTertiary,
                      }}
                    >
                      <ClusterOutlined style={{ marginRight: 4 }} />
                      {r.node.name}
                    </span>
                  </Tooltip>
                )}
              </span>
            ),
          },
          {
            title: t('inbounds.network'),
            key: 'network',
            render: (_, r) => (
              <Space size={4}>
                <Tag color={PROTOCOL_COLOR}>{r.protocol.kind}</Tag>
                {/* WireGuard's stored transport is a placeholder the layer
                    validation needs; the socket is UDP. Printing "TCP" here
                    would be the panel telling the operator the wrong thing
                    about a port they may have to open. */}
                <Tag>
                  {r.protocol.kind === 'wireguard'
                    ? 'UDP'
                    : TRANSPORT_LABEL[r.transport.kind]}
                </Tag>
                {vlessFlow(r) === 'xtls-rprx-vision' && (
                  <Tag color="purple">Vision</Tag>
                )}
                <MaskMissingTag kind={r.finalmask.kind} node={r.node ?? null} />
              </Space>
            ),
          },
          {
            title: t('inbounds.address'),
            key: 'address',
            render: (_, r) => (
              <Typography.Text code>
                {r.listen}:{r.port}
              </Typography.Text>
            ),
          },
          {
            title: t('inbounds.traffic'),
            key: 'traffic',
            width: 200,
            render: (_, r) => {
              const tr = trafficOf(r);
              if (!tr) {
                return <Typography.Text type="secondary">—</Typography.Text>;
              }
              return (
                <TrafficCell
                  up={fmtBytes(tr.up)}
                  down={fmtBytes(tr.down)}
                  live={tr.live}
                />
              );
            },
          },
          {
            // Click-through to Clients page filtered by this inbound. Replaces
            // the old expandable-row nested table; the count comes from the
            // page-level clients-count query so we don't N+1 the inbound list.
            title: t('inbounds.clientsColumn'),
            key: 'clients_count',
            width: 110,
            render: (_, r) => {
              // A node's client rows name their inbound by its composite id.
              const count = clientCountByInbound.get(r.key) ?? 0;
              return (
                <Tag
                  color={count > 0 ? 'geekblue' : 'default'}
                  style={{ cursor: 'pointer' }}
                  onClick={() => {
                    setInboundIdFilter(r.key);
                    setCurrentPage('clients');
                  }}
                  title={t('inbounds.clientsColumnGoto')}
                >
                  {count} <TeamOutlined style={{ marginLeft: 4 }} />
                </Tag>
              );
            },
          },
          {
            title: t('inbounds.actions'),
            key: 'actions',
            width: 110,
            align: 'right',
            render: (_, r) => (
              <Space>
                <Button
                  type="text"
                  size="small"
                  icon={<EditOutlined />}
                  onClick={() => openEdit(r)}
                />
                <Popconfirm
                  title={t('inbounds.deleteConfirm')}
                  okType="danger"
                  okText={t('common.delete')}
                  cancelText={t('common.cancel')}
                  onConfirm={() => del.mutate(r)}
                >
                  <Button type="text" danger size="small" icon={<DeleteOutlined />} />
                </Popconfirm>
              </Space>
            ),
          },
        ]}
        locale={{
          emptyText: (
            <div style={{ padding: 40, textAlign: 'center' }}>
              <CloudOutlined style={{ fontSize: 32, color: token.colorTextTertiary }} />
              <div style={{ marginTop: 12, color: token.colorTextSecondary }}>
                {t('inbounds.empty')}
              </div>
            </div>
          ),
        }}
      />

      <Modal
        // `destroyOnHidden` forces the Form (and its `useForm` instance
        // state) to fully unmount when the modal closes. Without it, the
        // form retains the previous open's values and `initialValues`
        // change is ignored on the second open.
        destroyOnHidden
        open={editOpen}
        title={
          editing
            ? t('inbounds.editTitle', {
                tag: editing.node ? `${editing.tag} · ${editing.node.name}` : editing.tag,
              })
            : t('inbounds.newTitle')
        }
        onCancel={() => {
          setEditOpen(false);
          setEditing(null);
        }}
        onOk={() => form.submit()}
        confirmLoading={save.isPending}
        // Compact form: ~540px on desktop, full-bleed on mobile. Most
        // fields stack single-column; only naturally-narrow pairs share a
        // row via inline flex (Antd Grid breakpoints look at viewport,
        // not container, so they wouldn't help inside a narrow modal).
        width={isMobile ? '100%' : 540}
        style={
          isMobile ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 } : undefined
        }
        styles={{
          // `scrollbar-gutter: stable` reserves a fixed-width gutter for
          // the scrollbar. Antd v6's modal body has `padding: 0` by
          // default (the content padding sits on `.ant-modal-container`
          // instead), so the gutter ends up flush against the rightmost
          // inputs. Explicit body padding gives the scrollbar visible
          // breathing room from form controls on Windows/Linux native
          // bars. (Mac uses overlay bars and is unaffected either way.)
          body: {
            scrollbarGutter: 'stable',
            paddingInline: 12,
            paddingBlock: 4,
            ...(isMobile ? { maxHeight: 'calc(100dvh - 160px)', overflowY: 'auto' } : {}),
          },
        }}
        okText={t('common.save')}
        cancelText={t('common.cancel')}
      >
        {/* Where a new one goes, once there is a node to put it on. Outside
            the form: it picks the address, it is no part of the inbound. */}
        {!editing && servers.length > 0 && (
          <div style={{ marginTop: 8 }}>
            <div style={{ marginBottom: 8 }}>{t('inbounds.server')}</div>
            <Select
              value={createOn}
              onChange={setCreateOn}
              style={{ width: '100%' }}
              options={[
                { value: THIS_SERVER, label: t('inbounds.thisServer') },
                ...servers.map((n) => ({
                  value: n.id,
                  label:
                    nodeOnline(n.id) === false
                      ? `${n.name} — ${t('inbounds.nodeDown')}`
                      : n.name,
                  disabled: nodeOnline(n.id) === false,
                })),
              ]}
            />
          </div>
        )}
        <ApiScopeContext.Provider value={formScope}>
          <InboundForm
            formKey={formKey}
            form={form}
            editing={editing}
            onFinish={handleFinish}
            onEditingChange={handleEditingChange}
            apiBase={apiBase(editing)}
          />
        </ApiScopeContext.Provider>
      </Modal>
    </div>
  );
}
