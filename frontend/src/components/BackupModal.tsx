/** Dashboard → Управление → Резервная копия.
 *
 *  Two tabs. «Скачать» hands over the whole panel database as one file and says
 *  what is in it. «Восстановить» never applies a file blind: it is read first
 *  (`/backup/inspect`), shown next to what the panel holds now, and only then
 *  can it replace it. */
import {
  Alert,
  App,
  Button,
  Grid,
  Modal,
  Segmented,
  Skeleton,
  Spin,
  Typography,
  Upload,
  theme,
} from 'antd';
import {
  ArrowRightOutlined,
  CheckOutlined,
  CloseOutlined,
  CloudServerOutlined,
  DownloadOutlined,
  ExportOutlined,
  FileOutlined,
  InboxOutlined,
  LockOutlined,
  ReloadOutlined,
  RollbackOutlined,
  SettingOutlined,
  TeamOutlined,
} from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useLoadState } from '@/api/loadState';
import { AutoHeight } from '@/components/AutoHeight';
import { LoadError } from '@/components/LoadState';
import { normaliseClientPrefix } from '@/pages/Settings/prefix';
import type {
  BackupCounts,
  BackupInspect,
  BackupSummary,
  PanelSettings,
  RestoreResult,
} from '@/api/types';

type Tab = 'download' | 'restore';

/** Restore swaps every table and rebuilds xray; the dump itself is a VACUUM of
 *  a small database. Both outlast the 15 s global timeout on a slow link. */
const LONG_REQUEST = 3 * 60_000;

/** Entrance for a block that arrives after the modal is already open: it fades
 *  and rises into place `n` beats after the first one (see motion.css). */
function stagger(n: number): { className: string; style: CSSProperties } {
  return { className: 'app-stagger-in', style: { '--stagger': n } as CSSProperties };
}

/** The tab's vertical stack. */
const STACK: CSSProperties = { display: 'flex', flexDirection: 'column', gap: 14 };

interface Props {
  open: boolean;
  onClose: () => void;
}

export function BackupModal({ open, onClose }: Props) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.sm;
  // Every page shows another database after a restore, so everything cached is
  // refetched — but only once the modal is gone. Refetching while it is open
  // re-renders the whole panel behind it in the very frames the result is
  // animating in, which is what made that animation stutter; and nothing behind
  // the mask is visible anyway. If the backup carried another admin, the
  // refetch meets a 401 and logs out, which is right: this session belongs to
  // the replaced account.
  const restored = useRef(false);
  return (
    <Modal
      open={open}
      title={t('backup.title')}
      onCancel={onClose}
      afterClose={() => {
        if (!restored.current) return;
        restored.current = false;
        void qc.invalidateQueries();
      }}
      footer={null}
      // Every open starts clean: no file left picked, no stale comparison.
      destroyOnHidden
      width={isMobile ? '100%' : 560}
      centered={!isMobile}
      style={isMobile ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 } : undefined}
      wrapClassName={isMobile ? 'app-modal-fullscreen' : undefined}
    >
      <BackupBody onClose={onClose} onRestored={() => (restored.current = true)} />
    </Modal>
  );
}

function BackupBody({ onClose, onRestored }: { onClose: () => void; onRestored: () => void }) {
  const { t } = useTranslation();
  const [tab, setTab] = useState<Tab>('download');
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14, paddingTop: 8 }}>
      <Segmented<Tab>
        block
        value={tab}
        onChange={setTab}
        options={[
          { label: t('backup.tabDownload'), value: 'download' },
          { label: t('backup.tabRestore'), value: 'restore' },
        ]}
      />
      {/* The modal grows and shrinks with its content rather than snapping —
          a dropped file, an arriving comparison, a switched tab. */}
      <AutoHeight>
        <div key={tab} className="app-page-fade" style={STACK}>
          {tab === 'download' ? (
            <DownloadTab onClose={onClose} />
          ) : (
            <RestoreTab onClose={onClose} onRestored={onRestored} />
          )}
        </div>
      </AutoHeight>
    </div>
  );
}

function DownloadTab({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const summaryQ = useQuery({
    queryKey: ['backup-summary'],
    queryFn: async () => (await apiClient.get<BackupSummary>('/backup/summary')).data,
    staleTime: 0,
  });
  const state = useLoadState([summaryQ]);
  const counts = summaryQ.data?.counts;

  const download = useMutation({
    mutationFn: async () => {
      const resp = await apiClient.get<Blob>('/backup', {
        responseType: 'blob',
        timeout: LONG_REQUEST,
      });
      const disposition = String(resp.headers['content-disposition'] ?? '');
      const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? 'rx-ui-backup.db';
      saveBlob(resp.data, name);
    },
    onSuccess: () => message.success(t('backup.downloaded')),
    onError: async (err: unknown) =>
      message.error((await blobErrorMessage(err)) ?? t('backup.downloadError')),
  });

  return (
    <>
      <LoadError state={state} />
      {counts && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <CountRow n={0} icon={<CloudServerOutlined />} label={t('backup.inbounds')} value={counts.inbounds} />
          <CountRow n={1} icon={<TeamOutlined />} label={t('backup.clients')} value={counts.clients} />
          <CountRow
            n={2}
            icon={<ExportOutlined />}
            label={t('backup.outboundsRules')}
            value={`${counts.outbounds} · ${counts.rules}`}
          />
          <CountRow
            n={3}
            icon={<SettingOutlined />}
            label={t('backup.settings')}
            value={<CheckOutlined style={{ color: 'var(--success)' }} />}
          />
        </div>
      )}
      {/* Four rows' worth of placeholder, so the counts arriving replace it in
          place instead of pushing the warning down. */}
      {state.blocked && <CountsSkeleton rows={4} />}
      <Alert type="warning" showIcon icon={<LockOutlined />} title={t('backup.secretsWarning')} />
      <Footer
        start={
          summaryQ.data && (
            <Typography.Text type="secondary" style={{ fontSize: 12, fontFamily: 'var(--font-mono)' }}>
              ≈ {fmtBytes(summaryQ.data.size_bytes)}
            </Typography.Text>
          )
        }
      >
        <Button onClick={onClose}>{t('common.close')}</Button>
        <Button
          type="primary"
          icon={<DownloadOutlined />}
          loading={download.isPending}
          onClick={() => download.mutate()}
        >
          {t('backup.download')}
        </Button>
      </Footer>
    </>
  );
}

function RestoreTab({ onClose, onRestored }: { onClose: () => void; onRestored: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<RestoreResult | null>(null);

  const inspect = useMutation({
    mutationFn: async (f: File) =>
      (
        await apiClient.post<BackupInspect>('/backup/inspect', f, {
          headers: { 'Content-Type': 'application/octet-stream' },
          timeout: LONG_REQUEST,
        })
      ).data,
  });

  const restore = useMutation({
    mutationFn: async (f: File) =>
      (
        await apiClient.post<RestoreResult>('/backup/restore', f, {
          headers: { 'Content-Type': 'application/octet-stream' },
          timeout: LONG_REQUEST,
        })
      ).data,
    // The result is the modal's own content now — no toast on top of it, and
    // the cache refresh waits for the modal to close (see BackupModal).
    onSuccess: (r) => {
      setResult(r);
      onRestored();
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('backup.restoreError')),
  });

  const pick = (f: File) => {
    setFile(f);
    inspect.mutate(f);
  };
  const clear = () => {
    setFile(null);
    inspect.reset();
  };

  if (result) return <RestoreDone result={result} onClose={onClose} />;

  return (
    <>
      {!file ? (
        <Upload.Dragger
          accept=".db,.sqlite,.sqlite3"
          multiple={false}
          showUploadList={false}
          beforeUpload={(f) => {
            pick(f);
            // Never let antd upload on its own: the file goes to /inspect first.
            return false;
          }}
        >
          <p className="ant-upload-drag-icon">
            <InboxOutlined />
          </p>
          <p className="ant-upload-text">{t('backup.dropTitle')}</p>
          <p className="ant-upload-hint">{t('backup.dropHint')}</p>
        </Upload.Dragger>
      ) : (
        <div {...stagger(0)}>
          <FileRow
            file={file}
            inspect={inspect.data}
            reading={inspect.isPending}
            onClear={restore.isPending ? undefined : clear}
          />
        </div>
      )}
      {/* Holds the comparison's place while the file is read: the modal grows
          once, to roughly its final height, instead of shrinking around the
          file row and then growing again when the answer lands. */}
      {inspect.isPending && <CountsSkeleton rows={5} />}
      {inspect.isError && (
        <div {...stagger(1)}>
          <Alert
            type="error"
            showIcon
            title={apiErrorMessage(inspect.error) ?? t('backup.readError')}
            action={
              <Button size="small" onClick={clear}>
                {t('backup.pickAnother')}
              </Button>
            }
          />
        </div>
      )}
      {inspect.data && (
        // Recedes while the restore runs (it takes a couple of seconds: xray is
        // restarted inside it), so the spinner is not the only sign of work.
        <div
          style={{
            ...STACK,
            opacity: restore.isPending ? 0.45 : 1,
            transition: 'opacity 0.25s ease',
          }}
        >
          <Comparison now={inspect.data.current} backup={inspect.data.backup} />
          <div {...stagger(6)}>
            <Alert type="warning" showIcon title={t('backup.replaceWarning')} />
          </div>
        </div>
      )}
      <Footer>
        <Button onClick={onClose} disabled={restore.isPending}>
          {t('common.cancel')}
        </Button>
        <Button
          type="primary"
          danger
          icon={<RollbackOutlined />}
          disabled={!inspect.data}
          loading={restore.isPending}
          onClick={() => file && restore.mutate(file)}
        >
          {t('backup.restore')}
        </Button>
      </Footer>
    </>
  );
}

/** After the swap: what happened, and the one thing left to do, if any. */
function RestoreDone({ result, onClose }: { result: RestoreResult; onClose: () => void }) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const [restarting, setRestarting] = useState(false);

  const restartPanel = async () => {
    setRestarting(true);
    // Where the panel will answer after the restart: the backup's own port,
    // prefix and scheme. Unreadable (another admin in the backup → 401) means
    // reloading here and letting the operator find their way.
    let next: string | null = null;
    try {
      const s = (await apiClient.get<PanelSettings>('/settings/panel')).data;
      const scheme = s.panel_tls_enabled ? 'https' : 'http';
      const path = normaliseClientPrefix(s.panel_base_path);
      next = `${scheme}://${window.location.hostname}:${s.panel_port}${path || '/'}`;
    } catch {
      next = null;
    }
    try {
      await apiClient.post('/settings/panel/restart');
    } catch {
      // The process exits mid-response, so a transport error is expected.
    }
    message.info({ content: t('backup.restarting'), duration: 8 });
    window.setTimeout(() => {
      if (next) window.location.href = next;
      else window.location.reload();
    }, 4000);
  };

  return (
    <>
      <div {...stagger(0)}>
        {result.xray_error ? (
          <Alert type="error" showIcon title={t('backup.xrayError', { error: result.xray_error })} />
        ) : (
          <Alert type="success" showIcon title={t('backup.restored')} />
        )}
      </div>
      {result.panel_restart && (
        <div {...stagger(1)}>
          <Alert type="info" showIcon title={t('backup.restartNeeded')} />
        </div>
      )}
      <Footer>
        <Button onClick={onClose}>{t('common.close')}</Button>
        {result.panel_restart && (
          <Button type="primary" icon={<ReloadOutlined />} loading={restarting} onClick={restartPanel}>
            {t('backup.restartPanel')}
          </Button>
        )}
      </Footer>
    </>
  );
}

function CountRow({
  n,
  icon,
  label,
  value,
}: {
  n: number;
  icon: ReactNode;
  label: string;
  value: ReactNode;
}) {
  const { token } = theme.useToken();
  const enter = stagger(n);
  return (
    <div
      className={enter.className}
      style={{
        ...enter.style,
        display: 'flex',
        alignItems: 'center',
        gap: 10,
        padding: '10px 14px',
        borderRadius: token.borderRadius,
        background: token.colorFillQuaternary,
      }}
    >
      <span style={{ color: token.colorTextSecondary, display: 'inline-flex' }}>{icon}</span>
      <span style={{ flex: 1 }}>{label}</span>
      <span style={{ color: token.colorTextSecondary }}>{value}</span>
    </div>
  );
}

function FileRow({
  file,
  inspect,
  reading,
  onClear,
}: {
  file: File;
  inspect: BackupInspect | undefined;
  reading: boolean;
  onClear?: () => void;
}) {
  const { t, i18n } = useTranslation();
  const { token } = theme.useToken();
  const details = [
    inspect?.created_at
      ? t('backup.createdAt', { date: fmtDate(inspect.created_at, i18n.language) })
      : inspect && t('backup.noStamp'),
    inspect?.panel_version && t('backup.panelVersion', { version: inspect.panel_version }),
    fmtBytes(file.size),
  ].filter(Boolean);
  return (
    <div
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 12,
        padding: '10px 14px',
        borderRadius: token.borderRadius,
        background: token.colorFillQuaternary,
      }}
    >
      {reading ? (
        <Spin size="small" />
      ) : (
        <FileOutlined style={{ fontSize: 20, color: token.colorPrimary }} />
      )}
      <div style={{ flex: 1, minWidth: 0 }}>
        <Typography.Text ellipsis style={{ display: 'block' }}>
          {file.name}
        </Typography.Text>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {reading ? t('backup.reading') : details.join(' · ')}
        </Typography.Text>
      </div>
      {onClear && (
        <Button
          type="text"
          size="small"
          icon={<CloseOutlined />}
          onClick={onClear}
          aria-label={t('backup.pickAnother')}
        />
      )}
    </div>
  );
}

/** «Сейчас → В копии». A count the restore would shrink is the one to notice,
 *  so it alone is coloured. */
function Comparison({ now, backup }: { now: BackupCounts; backup: BackupCounts }) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const rows: [string, keyof BackupCounts][] = [
    [t('backup.inbounds'), 'inbounds'],
    [t('backup.clients'), 'clients'],
    [t('sidebar.outbounds'), 'outbounds'],
    [t('sidebar.rules'), 'rules'],
  ];
  const head = stagger(1);
  const muted = { ...head.style, color: token.colorTextTertiary, fontSize: 12 };
  return (
    <div
      style={{
        display: 'grid',
        gridTemplateColumns: '1fr auto 16px auto',
        gap: '6px 14px',
        alignItems: 'center',
        padding: '2px 14px',
      }}
    >
      <span />
      <span className={head.className} style={muted}>
        {t('backup.now')}
      </span>
      <span />
      <span className={head.className} style={muted}>
        {t('backup.inBackup')}
      </span>
      {rows.map(([label, key], i) => (
        <Row key={key} n={i + 2} label={label} now={now[key]} backup={backup[key]} />
      ))}
    </div>
  );
}

/** One line of the comparison. Its four cells are grid items in their own
 *  right, so each carries the row's entrance. */
function Row({ n, label, now, backup }: { n: number; label: string; now: number; backup: number }) {
  const { token } = theme.useToken();
  const { className, style } = stagger(n);
  return (
    <>
      <span className={className} style={style}>
        {label}
      </span>
      <span className={className} style={{ ...style, color: token.colorTextSecondary, textAlign: 'right' }}>
        {now}
      </span>
      <ArrowRightOutlined
        className={className}
        style={{ ...style, color: token.colorTextTertiary, fontSize: 12 }}
      />
      <span
        className={className}
        style={{ ...style, textAlign: 'right', color: backup < now ? token.colorWarning : undefined }}
      >
        {backup}
      </span>
    </>
  );
}

/** Placeholder lines in the shape of the rows they stand in for. */
function CountsSkeleton({ rows }: { rows: number }) {
  return (
    <div className="app-page-fade" style={{ padding: '4px 14px' }}>
      <Skeleton
        active
        title={false}
        paragraph={{ rows, width: Array.from({ length: rows }, () => '100%') }}
      />
    </div>
  );
}

/** The modal's button row, inside the body so each tab owns its buttons. */
function Footer({ start, children }: { start?: ReactNode; children: ReactNode }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 4 }}>
      <div style={{ flex: 1, minWidth: 0 }}>{start}</div>
      {children}
    </div>
  );
}

function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** A failed blob request carries its `{ "error": … }` body as a Blob, which
 *  `apiErrorMessage` cannot read. */
async function blobErrorMessage(err: unknown): Promise<string | null> {
  const data = (err as { response?: { data?: unknown } } | undefined)?.response?.data;
  if (data instanceof Blob) {
    try {
      const body = JSON.parse(await data.text()) as { error?: string };
      if (body.error) return body.error;
    } catch {
      // Not JSON — fall through to the transport-level wording.
    }
  }
  return apiErrorMessage(err);
}

function fmtBytes(bytes: number): string {
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function fmtDate(iso: string, locale: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return new Intl.DateTimeFormat(locale, {
    day: 'numeric',
    month: 'short',
    year: d.getFullYear() === new Date().getFullYear() ? undefined : 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(d);
}
