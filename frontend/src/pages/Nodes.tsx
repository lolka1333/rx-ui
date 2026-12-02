/** Nodes — other panels this one manages.
 *
 *  The list of them, whether each answers right now, and its clients with what
 *  they used there. A node is an ordinary panel that issued a node key (its
 *  Settings → Access); the address and that key are all this side needs.
 *  Status is probed live by the backend on every refresh, so the page polls. */
import {
  App,
  Button,
  Card,
  Form,
  Grid,
  Input,
  Modal,
  Popconfirm,
  Space,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
} from 'antd';
import {
  ClusterOutlined,
  DeleteOutlined,
  EditOutlined,
  PlusOutlined,
} from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import dayjs from 'dayjs';
import utc from 'dayjs/plugin/utc';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useLoadState } from '@/api/loadState';
import { LoadError, LoadStale } from '@/components/LoadState';
import { TrafficCell } from '@/components/TrafficCell';
import { fmtBytes } from '@/lib/format';
import { useNav } from '@/stores/nav';
import type { Client, NodeClientShare, NodeCreate, NodeState, NodeUpdate, NodeView } from '@/api/types';
import type { NodeSharesMap } from '@/pages/Clients/nodeTraffic';

// The traffic stamp is UTC from SQLite's datetime('now'); shown in local time.
dayjs.extend(utc);

/** A node that went down shows within one tick; the probe itself is bounded at
 *  5 s on the backend, so ticks never pile up. */
const POLL_MS = 10_000;
/** Adding or re-pointing a node waits on the node's answer (up to 5 s). */
const SAVE_TIMEOUT = 20_000;

const STATE_COLOR: Record<NodeState, string> = {
  online: 'success',
  offline: 'error',
  unauthorized: 'warning',
  error: 'error',
};

export function Nodes() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.md;
  // `undefined` = closed, `null` = adding, a node = editing it.
  const [editing, setEditing] = useState<NodeView | null | undefined>(undefined);
  // Pages stay mounted; a hidden one must not keep asking every node.
  const isActive = useNav((st) => st.current === 'nodes');

  const nodesQ = useQuery({
    queryKey: ['nodes'],
    queryFn: async () => (await apiClient.get<NodeView[]>('/nodes', { timeout: SAVE_TIMEOUT })).data,
    refetchInterval: isActive ? POLL_MS : false,
  });
  // Same keys as the Clients page, so the two pages share one cache.
  const trafficQ = useQuery({
    queryKey: ['nodes-traffic'],
    queryFn: async () => (await apiClient.get<NodeSharesMap>('/nodes/traffic')).data,
    refetchInterval: isActive ? POLL_MS : false,
  });
  const clientsQ = useQuery({
    queryKey: ['clients-global', null],
    queryFn: async () => (await apiClient.get<Client[]>('/clients')).data,
  });
  const page = useLoadState([nodesQ], [trafficQ, clientsQ]);
  const nodes = nodesQ.data ?? [];
  // Per node: its clients, from the per-email map the backend serves.
  const byNode = useMemo(() => {
    const out = new Map<string, { email: string; share: NodeClientShare }[]>();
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

  const del = useMutation({
    mutationFn: async (id: string) => apiClient.delete(`/nodes/${id}`),
    onSuccess: () => {
      message.success(t('nodes.deleted'));
      void qc.invalidateQueries({ queryKey: ['nodes'] });
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });

  if (page.blocked) return null;
  if (page.failed) return <LoadError state={page} />;

  const addButton = (
    <Button type="primary" icon={<PlusOutlined />} onClick={() => setEditing(null)}>
      {t('nodes.add')}
    </Button>
  );

  return (
    <div className="app-content-reveal">
      <LoadStale state={page} />
      {nodes.length > 0 && (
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
      ) : (
        <Table<NodeView>
          rowKey="id"
          dataSource={nodes}
          pagination={false}
          scroll={{ x: 'max-content' }}
          size={isMobile ? 'small' : 'middle'}
          expandable={{
            rowExpandable: (n) => (byNode.get(n.id)?.length ?? 0) > 0,
            expandedRowRender: (n) => (
              <NodeClients rows={byNode.get(n.id) ?? []} localEmails={localEmails} />
            ),
          }}
          columns={[
            {
              title: t('nodes.node'),
              key: 'node',
              render: (_, n) => (
                <Space orientation="vertical" size={0}>
                  <Typography.Text strong>{n.name}</Typography.Text>
                  <Typography.Text type="secondary" style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>
                    {n.url}
                  </Typography.Text>
                </Space>
              ),
            },
            {
              title: t('nodes.status'),
              key: 'status',
              render: (_, n) => {
                const tag = (
                  <Tag color={STATE_COLOR[n.status.state]} style={{ marginInlineEnd: 0 }}>
                    {t(`nodes.state.${n.status.state}`)}
                    {n.status.latency_ms != null && ` · ${n.status.latency_ms} ms`}
                  </Tag>
                );
                return n.status.detail ? <Tooltip title={n.status.detail}>{tag}</Tooltip> : tag;
              },
            },
            {
              title: 'Xray',
              key: 'xray',
              render: (_, n) => {
                const info = n.status.info;
                if (!info) return <Typography.Text type="secondary">—</Typography.Text>;
                return (
                  <Space size={6}>
                    <span
                      style={{
                        width: 8,
                        height: 8,
                        borderRadius: '50%',
                        display: 'inline-block',
                        background: info.xray_running ? 'var(--success)' : 'var(--text-3)',
                      }}
                    />
                    <Typography.Text>
                      {info.xray_running ? (info.xray_version ?? '?') : t('nodes.xrayStopped')}
                    </Typography.Text>
                  </Space>
                );
              },
            },
            {
              title: t('nodes.load'),
              key: 'load',
              render: (_, n) => {
                const info = n.status.info;
                if (!info) return <Typography.Text type="secondary">—</Typography.Text>;
                return (
                  <Typography.Text type="secondary">
                    CPU {Math.round(info.cpu_percent)}% · RAM {fmtBytes(info.memory_used_bytes)} /{' '}
                    {fmtBytes(info.memory_total_bytes)}
                  </Typography.Text>
                );
              },
            },
            {
              title: t('nodes.inbounds'),
              key: 'inbounds',
              render: (_, n) =>
                n.status.info ? (
                  <Typography.Text>
                    {n.status.info.inbounds_enabled} / {n.status.info.inbounds_total}
                  </Typography.Text>
                ) : (
                  <Typography.Text type="secondary">—</Typography.Text>
                ),
            },
            {
              title: t('nodes.clients'),
              key: 'clients',
              render: (_, n) => <Typography.Text>{n.traffic.clients}</Typography.Text>,
            },
            {
              title: t('nodes.traffic'),
              key: 'traffic',
              width: 200,
              render: (_, n) => {
                if (!n.traffic.updated_at) {
                  return <Typography.Text type="secondary">{t('nodes.trafficNotRead')}</Typography.Text>;
                }
                // Moving while any of its clients is, as on the Clients page.
                const live = (byNode.get(n.id) ?? []).some(
                  ({ share }) => share.uplink_bps > 0 || share.downlink_bps > 0,
                );
                return (
                  <Tooltip
                    title={t('nodes.trafficReadAt', {
                      time: dayjs.utc(n.traffic.updated_at).local().format('DD.MM HH:mm:ss'),
                    })}
                  >
                    <div>
                      <TrafficCell
                        up={fmtBytes(n.traffic.uplink_total)}
                        down={fmtBytes(n.traffic.downlink_total)}
                        live={live}
                      />
                    </div>
                  </Tooltip>
                );
              },
            },
            {
              title: t('nodes.panel'),
              key: 'panel',
              render: (_, n) => (
                <Typography.Text type="secondary">
                  {n.status.info?.panel_version ? `v${n.status.info.panel_version}` : '—'}
                </Typography.Text>
              ),
            },
            {
              title: '',
              key: 'actions',
              width: 96,
              render: (_, n) => (
                <Space size={4}>
                  <Button
                    type="text"
                    size="small"
                    icon={<EditOutlined />}
                    aria-label={t('common.edit')}
                    onClick={() => setEditing(n)}
                  />
                  <Popconfirm
                    title={t('nodes.deleteConfirm', { name: n.name })}
                    okType="danger"
                    okText={t('common.delete')}
                    cancelText={t('common.cancel')}
                    onConfirm={() => del.mutate(n.id)}
                  >
                    <Button type="text" danger size="small" icon={<DeleteOutlined />} aria-label={t('common.delete')} />
                  </Popconfirm>
                </Space>
              ),
            },
          ]}
        />
      )}

      <NodeFormModal editing={editing} onClose={() => setEditing(undefined)} />
    </div>
  );
}

/** A node's clients, under its row: what each used there, and whether this
 *  panel has the same email — a client only a node knows shows nowhere else. */
function NodeClients({
  rows,
  localEmails,
}: {
  rows: { email: string; share: NodeClientShare }[];
  localEmails: Set<string>;
}) {
  const { t } = useTranslation();
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr auto', gap: '6px 16px', alignItems: 'center', padding: '4px 8px' }}>
      {rows.map(({ email, share }) => (
        <span key={email} style={{ display: 'contents' }}>
          <span
            aria-label={share.online ? t('clients.statusOnline') : t('clients.statusOffline')}
            style={{
              width: 8,
              height: 8,
              borderRadius: '50%',
              background: share.online ? 'var(--success)' : 'var(--text-3)',
            }}
          />
          <Space size={8}>
            <Typography.Text>{email}</Typography.Text>
            {!localEmails.has(email) && <Tag style={{ marginInlineEnd: 0 }}>{t('nodes.onlyOnNode')}</Tag>}
          </Space>
          <Typography.Text type="secondary" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
            ↑ {fmtBytes(share.uplink_total)} ↓ {fmtBytes(share.downlink_total)}
          </Typography.Text>
        </span>
      ))}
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
