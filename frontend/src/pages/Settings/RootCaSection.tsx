/**
 * Root CAs — the certificates the core (and, by default, the panel itself)
 * trusts when it checks a TLS server: the set the image ships, minus the ones
 * switched off here, plus the operator's own.
 *
 * Every change saves at once — the whole store goes up in one PUT and the
 * fresh view comes back — so there is nothing for the page's unsaved-changes
 * bar to hold. Switches move before the answer arrives; a refused save puts
 * them back. The core reads roots only at start, so after a change the page
 * asks for a restart.
 */
import { App, Button, Input, Pagination, Popconfirm, Segmented, Switch, Tooltip } from 'antd';
import {
  AuditOutlined,
  DeleteOutlined,
  DownloadOutlined,
  FolderOpenOutlined,
  InfoCircleOutlined,
  LoadingOutlined,
  PlusOutlined,
  ReloadOutlined,
  SearchOutlined,
  WarningOutlined,
} from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useMemo, useRef, useState } from 'react';
import type { ClipboardEvent, DragEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { fmtCertDate } from '@/lib/certDate';
import { apiErrorMessage } from '@/api/errors';
import { useLoadState } from '@/api/loadState';
import { LoadError, LoadStale } from '@/components/LoadState';
import type {
  CustomCa,
  InspectedCert,
  SystemRoot,
  TrustStoreUpdate,
  TrustStoreView,
} from '@/api/types';
import { AddCaModal, type AddMode, type AddPreset } from './AddCaModal';
import { FieldLabel, RowSwitch, SectionFrame } from './fields';
import {
  cnOf,
  expiryOf,
  fileToPem,
  isExpired,
  pemFileName,
  saveText,
  searchText,
  shortFingerprint,
  toUpdate,
} from './trustCert';

const KEY = ['trust-store'] as const;
const PAGE_SIZE = 10;

type Filter = 'all' | 'on' | 'off' | 'expired';

export function RootCaSection({ active }: { active: boolean }) {
  const { t } = useTranslation();
  const { message, modal } = App.useApp();
  const qc = useQueryClient();

  // Saves go out one at a time, each carrying the store as it stands when it
  // leaves. The PUT replaces the whole store, so two in flight at once would
  // race on the server — whichever it handled last would win, quietly dropping
  // the other flip. `latest` is the view with every flip so far applied, ahead
  // of the server; `pending` counts saves queued or in flight; a failure bumps
  // `gen`, which cancels the saves queued behind it — they were built on top
  // of the change the server just refused.
  const latest = useRef<TrustStoreView | null>(null);
  const queue = useRef<Promise<unknown>>(Promise.resolve());
  const pending = useRef(0);
  const gen = useRef(0);
  const lastSent = useRef('');
  const lastRes = useRef<TrustStoreView | null>(null);

  // Fetched while the tab is on screen, and polled there: the restart banner
  // has to clear when the core is restarted from the sidebar too.
  const query = useQuery<TrustStoreView>({
    queryKey: KEY,
    queryFn: async () => {
      const data = (await apiClient.get<TrustStoreView>('/trust-store')).data;
      // A save is on its way: what is on screen is newer than this answer.
      return pending.current > 0 ? (qc.getQueryData<TrustStoreView>(KEY) ?? data) : data;
    },
    enabled: active,
    staleTime: 5_000,
    refetchInterval: active ? 15_000 : false,
  });
  const state = useLoadState([query]);
  const view = query.data;

  const enqueue = useCallback(
    (build: (base: TrustStoreView) => TrustStoreUpdate): Promise<boolean> => {
      const myGen = gen.current;
      pending.current += 1;
      const job = queue.current.then(async (): Promise<boolean> => {
        try {
          if (myGen !== gen.current) return false;
          const base = latest.current ?? qc.getQueryData<TrustStoreView>(KEY);
          if (!base) return false;
          const body = build(base);
          // Flips made in one burst are all in the first save that leaves, so
          // the saves queued behind it carry the same state: send it once.
          const sent = JSON.stringify(body);
          let res = sent === lastSent.current ? lastRes.current : null;
          if (!res) {
            res = (await apiClient.put<TrustStoreView>('/trust-store', body)).data;
            lastSent.current = sent;
            lastRes.current = res;
          }
          if (pending.current === 1) {
            latest.current = null;
            qc.setQueryData(KEY, res);
          }
          return true;
        } catch (err) {
          gen.current += 1;
          latest.current = null;
          message.error(apiErrorMessage(err) ?? t('trust.saveError'));
          void qc.invalidateQueries({ queryKey: KEY });
          return false;
        } finally {
          pending.current -= 1;
          // The burst is over; the next save is judged afresh.
          if (pending.current === 0) {
            lastSent.current = '';
            lastRes.current = null;
          }
        }
      });
      queue.current = job;
      return job;
    },
    [qc, message, t],
  );

  /** Flips something on screen at once and queues the save. Built on the
   *  newest view — not the last answer — so quick flips stack. */
  const change = useCallback(
    (fn: (v: TrustStoreView) => TrustStoreView) => {
      const base = latest.current ?? qc.getQueryData<TrustStoreView>(KEY);
      if (!base) return;
      const next = fn(base);
      if (!next.system_roots && !next.custom.some((c) => c.enabled)) {
        message.warning(t('trust.needOneCa'));
        return;
      }
      latest.current = next;
      qc.setQueryData(KEY, next);
      void enqueue((v) => toUpdate(v));
    },
    [qc, enqueue, message, t],
  );

  const addPems = useCallback(
    async (pems: string[]): Promise<boolean> => {
      const ok = await enqueue((v) => {
        const body = toUpdate(v);
        return {
          ...body,
          custom: [...body.custom, ...pems.map((pem) => ({ pem, enabled: true }))],
        };
      });
      if (ok) message.success(t('trust.added', { count: pems.length }));
      return ok;
    },
    [enqueue, message, t],
  );

  const restart = useMutation({
    mutationFn: async () => apiClient.post('/xray/restart'),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: KEY });
      void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
      message.success(t('dashboard.xrayRestartedToast'));
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });

  // The add dialog: opened from the buttons on an empty form, or from a drop
  // on the page with the certificates already read.
  const [addOpen, setAddOpen] = useState(false);
  const [addMode, setAddMode] = useState<AddMode>('paste');
  const [preset, setPreset] = useState<AddPreset | null>(null);
  const openAdd = (mode: AddMode, withPreset: AddPreset | null = null) => {
    setAddMode(mode);
    setPreset(withPreset);
    setAddOpen(true);
  };
  const inspect = useMutation({
    mutationFn: async ({ pem }: { pem: string; mode: AddMode }) =>
      (await apiClient.post<InspectedCert[]>('/trust-store/inspect', { pem })).data,
    onSuccess: (candidates, { mode }) => openAdd(mode, { mode, candidates }),
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });

  const reset = () =>
    modal.confirm({
      title: t('trust.resetConfirmTitle'),
      content: t('trust.resetConfirmBody'),
      okText: t('trust.resetAction'),
      okButtonProps: { danger: true },
      cancelText: t('common.cancel'),
      onOk: async () => {
        const ok = await enqueue(() => ({
          custom: [],
          disabled_system: [],
          system_roots: true,
          for_panel: true,
        }));
        if (ok) message.success(t('trust.resetDone'));
      },
    });

  const existing = useMemo(
    () => new Set((view?.custom ?? []).map((c) => c.cert.fingerprint)),
    [view?.custom],
  );

  return (
    <SectionFrame title={t('trust.section')}>
      <LoadError state={state} />
      <LoadStale state={state} />
      {view && (
        <div className="app-ca-page app-content-reveal">
          {!view.core_applies && (
            <div className="app-ca-note is-info" role="note">
              <InfoCircleOutlined aria-hidden="true" />
              <span>{t('trust.platformNote')}</span>
            </div>
          )}

          {view.restart_required && (
            <div className="app-ca-restart" role="status">
              <span className="app-ca-restart-ic" aria-hidden="true">
                <WarningOutlined />
              </span>
              <div className="app-ca-restart-text">
                <div className="app-ca-restart-title">{t('trust.restartTitle')}</div>
                <div className="app-ca-restart-desc">{t('trust.restartBody')}</div>
              </div>
              <Button
                className="app-ca-restart-btn"
                icon={<ReloadOutlined />}
                loading={restart.isPending}
                onClick={() => restart.mutate()}
              >
                {t('trust.restartAction')}
              </Button>
            </div>
          )}

          <div className="app-settings-fieldgroup">
            <div className="app-ca-head">
              <h2 className="app-settings-fieldgroup-title">{t('trust.customTitle')}</h2>
              {/* One way in: fetching from a server is a tab of the same dialog. */}
              <div className="app-ca-head-actions">
                <Button type="primary" icon={<PlusOutlined />} onClick={() => openAdd('paste')}>
                  {t('trust.addCa')}
                </Button>
              </div>
            </div>
            <div className="app-settings-group">
              {view.custom.map((c) => (
                <CustomRow
                  key={c.cert.fingerprint}
                  ca={c}
                  onToggle={(on) =>
                    change((v) => ({
                      ...v,
                      custom: v.custom.map((x) =>
                        x.cert.fingerprint === c.cert.fingerprint ? { ...x, enabled: on } : x,
                      ),
                    }))
                  }
                  onRemove={() =>
                    change((v) => ({
                      ...v,
                      custom: v.custom.filter((x) => x.cert.fingerprint !== c.cert.fingerprint),
                    }))
                  }
                />
              ))}
              <AddTarget
                empty={view.custom.length === 0}
                busy={inspect.isPending}
                onPem={(pem, mode) => inspect.mutate({ pem, mode })}
                onOpen={() => openAdd('paste')}
              />
            </div>
          </div>

          <SystemGroup
            view={view}
            onToggle={(fp, on) =>
              change((v) => ({
                ...v,
                system: v.system.map((r) =>
                  r.cert.fingerprint === fp ? { ...r, enabled: on } : r,
                ),
                disabled_system: on
                  ? v.disabled_system.filter((x) => x !== fp)
                  : [...v.disabled_system.filter((x) => x !== fp), fp],
              }))
            }
          />

          <div className="app-settings-fieldgroup">
            <h2 className="app-settings-fieldgroup-title">{t('trust.applyTitle')}</h2>
            <div className="app-settings-group">
              <div className="app-field-switch app-ca-opt">
                <FieldLabel title={t('trust.systemRoots')} desc={t('trust.systemRootsDesc')} />
                <RowSwitch
                  checked={view.system_roots}
                  aria-label={t('trust.systemRoots')}
                  onChange={(on) => change((v) => ({ ...v, system_roots: on }))}
                />
              </div>
              <div className="app-field-switch app-ca-opt">
                <FieldLabel title={t('trust.forPanel')} desc={t('trust.forPanelDesc')} />
                <RowSwitch
                  checked={view.for_panel}
                  aria-label={t('trust.forPanel')}
                  onChange={(on) => change((v) => ({ ...v, for_panel: on }))}
                />
              </div>
              <div className="app-ca-opt">
                <FieldLabel title={t('trust.reset')} desc={t('trust.resetDesc')} />
                <Button danger onClick={reset} disabled={isDefault(view)}>
                  {t('trust.resetAction')}
                </Button>
              </div>
            </div>
          </div>
        </div>
      )}
      <AddCaModal
        open={addOpen}
        mode={addMode}
        preset={preset}
        existing={existing}
        onAdd={addPems}
        onClose={() => setAddOpen(false)}
      />
    </SectionFrame>
  );
}

function isDefault(v: TrustStoreView): boolean {
  return v.custom.length === 0 && v.disabled_system.length === 0 && v.system_roots && v.for_panel;
}

function CustomRow({
  ca,
  onToggle,
  onRemove,
}: {
  ca: CustomCa;
  onToggle: (on: boolean) => void;
  onRemove: () => void;
}) {
  const { t, i18n } = useTranslation();
  const c = ca.cert;
  const role = c.self_signed
    ? t('trust.roleRootShort')
    : t('trust.roleIntermediateShort', { issuer: cnOf(c.issuer) });
  return (
    <div className={`app-ca-row${ca.enabled ? '' : ' is-disabled'}`}>
      <span className="app-ca-tile" aria-hidden="true">
        <AuditOutlined />
      </span>
      {/* The switch alone sits on the right; the rarer download and delete
          live under the text, so nothing drops under it on a narrow card. */}
      <div className="app-ca-row-body">
        <div className="app-ca-row-text">
          <div className="app-ca-row-name">
            <span className="app-ca-row-title">{c.name}</span>
            <ExpiryBadge cert={c} />
            {!ca.enabled && <span className="app-ca-badge">{t('trust.disabledBadge')}</span>}
          </div>
          <div className="app-ca-row-meta">
            {[role, c.key, t('trust.validUntil', { date: fmtCertDate(c.not_after, i18n.language) })]
              .filter(Boolean)
              .join(' · ')}
          </div>
          <Tooltip title={c.fingerprint} placement="bottomLeft">
            <div className="app-ca-row-fp app-ca-mono">
              SHA-256 {shortFingerprint(c.fingerprint)}
            </div>
          </Tooltip>
        </div>
        <div className="app-ca-row-actions">
          <Button
            size="small"
            icon={<DownloadOutlined />}
            onClick={() => saveText(ca.pem, pemFileName(c))}
          >
            {t('trust.downloadPem')}
          </Button>
          <Popconfirm
            title={t('trust.removeConfirm', { name: c.name })}
            okText={t('common.delete')}
            okButtonProps={{ danger: true }}
            cancelText={t('common.cancel')}
            onConfirm={onRemove}
          >
            <Button size="small" danger icon={<DeleteOutlined />}>
              {t('common.delete')}
            </Button>
          </Popconfirm>
        </div>
      </div>
      <Switch
        className="app-ca-row-switch"
        checked={ca.enabled}
        onChange={onToggle}
        aria-label={t('trust.trustSwitch', { name: c.name })}
      />
    </div>
  );
}

/** Where a certificate is dropped or pasted straight onto the page. With no
 *  CAs of the operator's own yet it is the whole card — a centred invitation,
 *  clicking it picks files; once there are some it is one more row at the foot
 *  of the list, shaped like them, which opens the add dialog and has a file
 *  button of its own. Either way what arrives is read first and offered in the
 *  dialog: nothing is stored from here directly. */
function AddTarget({
  empty,
  busy,
  onPem,
  onOpen,
}: {
  empty: boolean;
  busy: boolean;
  onPem: (pem: string, mode: AddMode) => void;
  onOpen: () => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const [dragOver, setDragOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const pickFiles = () => {
    if (!busy) input.current?.click();
  };
  const readFiles = async (files: FileList | File[]) => {
    const list = Array.from(files);
    if (list.length === 0) return;
    try {
      onPem((await Promise.all(list.map(fileToPem))).join('\n'), 'file');
    } catch {
      message.error(t('trust.fileUnreadable'));
    }
  };
  const dropProps = {
    onDragOver: (e: DragEvent<HTMLElement>) => {
      e.preventDefault();
      setDragOver(true);
    },
    onDragLeave: (e: DragEvent<HTMLElement>) => {
      // Moving onto a child fires a leave on the parent; only leaving the
      // target itself ends the highlight.
      if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragOver(false);
    },
    onDrop: (e: DragEvent<HTMLElement>) => {
      e.preventDefault();
      setDragOver(false);
      if (busy) return;
      if (e.dataTransfer.files.length > 0) {
        void readFiles(e.dataTransfer.files);
        return;
      }
      const text = e.dataTransfer.getData('text/plain').trim();
      if (text) onPem(text, 'paste');
    },
    onPaste: (e: ClipboardEvent<HTMLElement>) => {
      const text = e.clipboardData.getData('text/plain').trim();
      if (text && !busy) {
        e.preventDefault();
        onPem(text, 'paste');
      }
    },
  };
  const fileInput = (
    <input
      ref={input}
      type="file"
      multiple
      accept=".pem,.crt,.cer,.der,.ca-bundle"
      hidden
      onChange={(e) => {
        if (e.target.files) void readFiles(e.target.files);
        e.target.value = '';
      }}
    />
  );

  if (empty) {
    return (
      <div
        role="button"
        tabIndex={0}
        aria-busy={busy}
        className={`app-ca-empty-drop${dragOver ? ' is-drag' : ''}`}
        onClick={pickFiles}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            pickFiles();
          }
        }}
        {...dropProps}
      >
        <span className="app-ca-empty-tile" aria-hidden="true">
          {busy ? <LoadingOutlined /> : <AuditOutlined />}
        </span>
        <span className="app-ca-empty-title">{t('trust.emptyTitle')}</span>
        <span className="app-ca-empty-body">{t('trust.emptyBody')}</span>
        {fileInput}
      </div>
    );
  }
  return (
    <div
      role="button"
      tabIndex={0}
      aria-busy={busy}
      className={`app-ca-addrow${dragOver ? ' is-drag' : ''}`}
      onClick={() => !busy && onOpen()}
      onKeyDown={(e) => {
        if (e.target === e.currentTarget && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          onOpen();
        }
      }}
      {...dropProps}
    >
      <span className="app-ca-addtile" aria-hidden="true">
        {busy ? <LoadingOutlined /> : <PlusOutlined />}
      </span>
      <span className="app-ca-addrow-text">
        <span className="app-ca-addrow-title">{t('trust.addRowTitle')}</span>
        <span className="app-ca-addrow-sub">{t('trust.addRowSub')}</span>
      </span>
      <Button
        icon={<FolderOpenOutlined />}
        disabled={busy}
        onClick={(e) => {
          e.stopPropagation();
          pickFiles();
        }}
      >
        {t('trust.pickFile')}
      </Button>
      {fileInput}
    </div>
  );
}

function SystemGroup({
  view,
  onToggle,
}: {
  view: TrustStoreView;
  onToggle: (fingerprint: string, on: boolean) => void;
}) {
  const { t } = useTranslation();
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const [page, setPage] = useState(1);

  const counts = useMemo(() => {
    const on = view.system.filter((r) => r.enabled).length;
    return {
      all: view.system.length,
      on,
      off: view.system.length - on,
      expired: view.system.filter((r) => isExpired(r.cert)).length,
    };
  }, [view.system]);
  const haystacks = useMemo(
    () => new Map(view.system.map((r) => [r.cert.fingerprint, searchText(r.cert)])),
    [view.system],
  );
  const rows = useMemo(() => {
    const q = query.trim().toLowerCase();
    return view.system.filter((r) => {
      if (filter === 'on' && !r.enabled) return false;
      if (filter === 'off' && r.enabled) return false;
      if (filter === 'expired' && !isExpired(r.cert)) return false;
      return !q || (haystacks.get(r.cert.fingerprint) ?? '').includes(q);
    });
  }, [view.system, haystacks, query, filter]);

  // A narrower list can end before the page the operator was on.
  const pages = Math.max(1, Math.ceil(rows.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const shown = rows.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE);

  return (
    <div className="app-settings-fieldgroup">
      <h2 className="app-settings-fieldgroup-title">{t('trust.systemTitle')}</h2>
      <div className="app-settings-group">
        {view.system.length === 0 ? (
          <div className="app-ca-empty">
            {view.core_applies ? t('trust.systemNoneCore') : t('trust.systemNonePlatform')}
          </div>
        ) : (
          <>
            {!view.system_roots && (
              <div className="app-ca-note is-info app-ca-inset-note" role="note">
                <InfoCircleOutlined aria-hidden="true" />
                <span>{t('trust.systemOffNote')}</span>
              </div>
            )}
            <div className="app-ca-toolbar">
              <Input
                allowClear
                prefix={<SearchOutlined />}
                value={query}
                placeholder={t('trust.searchPlaceholder')}
                aria-label={t('trust.searchPlaceholder')}
                onChange={(e) => {
                  setQuery(e.target.value);
                  setPage(1);
                }}
              />
              <Segmented<Filter>
                value={filter}
                onChange={(f) => {
                  setFilter(f);
                  setPage(1);
                }}
                options={[
                  { value: 'all', label: <FilterLabel text={t('trust.filterAll')} n={counts.all} /> },
                  { value: 'on', label: <FilterLabel text={t('trust.filterOn')} n={counts.on} /> },
                  { value: 'off', label: <FilterLabel text={t('trust.filterOff')} n={counts.off} /> },
                  {
                    value: 'expired',
                    label: <FilterLabel text={t('trust.filterExpired')} n={counts.expired} bad />,
                  },
                ]}
              />
            </div>
            <div className={`app-ca-table${view.system_roots ? '' : ' is-muted'}`}>
              <div className="app-ca-grid" role="table" aria-label={t('trust.systemTitle')}>
                <div className="app-ca-tr app-ca-th" role="row">
                  <span role="columnheader">{t('trust.colCert')}</span>
                  <span role="columnheader">{t('trust.colKey')}</span>
                  <span role="columnheader">{t('trust.colUntil')}</span>
                  <span role="columnheader">{t('trust.colFp')}</span>
                  <span role="columnheader" className="app-ca-td-sw">
                    {t('trust.colTrust')}
                  </span>
                </div>
                {shown.map((r) => (
                  <SystemRow key={r.cert.fingerprint} root={r} onToggle={onToggle} />
                ))}
                {shown.length === 0 && <div className="app-ca-empty">{t('trust.nothingFound')}</div>}
              </div>
            </div>
            {rows.length > 0 && (
              <div className="app-ca-foot">
                <span>
                  {t('trust.shown', {
                    from: (current - 1) * PAGE_SIZE + 1,
                    to: (current - 1) * PAGE_SIZE + shown.length,
                    total: rows.length,
                  })}
                </span>
                {pages > 1 && (
                  <Pagination
                    size="small"
                    current={current}
                    pageSize={PAGE_SIZE}
                    total={rows.length}
                    showSizeChanger={false}
                    onChange={setPage}
                  />
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

function FilterLabel({ text, n, bad = false }: { text: string; n: number; bad?: boolean }) {
  return (
    <span className="app-ca-filter">
      {text} <span className={bad && n > 0 ? 'app-ca-filter-n is-bad' : 'app-ca-filter-n'}>{n}</span>
    </span>
  );
}

function SystemRow({
  root,
  onToggle,
}: {
  root: SystemRoot;
  onToggle: (fingerprint: string, on: boolean) => void;
}) {
  const { t, i18n } = useTranslation();
  const c = root.cert;
  const org = c.organization && c.organization !== c.name ? c.organization : '';
  return (
    <div className={`app-ca-tr${root.enabled ? '' : ' is-disabled'}`} role="row">
      <span className="app-ca-td-name" role="cell">
        <span className="app-ca-td-title" title={c.name}>
          {c.name}
        </span>
        {org && (
          <span className="app-ca-td-org" title={org}>
            {org}
          </span>
        )}
      </span>
      <span className="app-ca-td-key" role="cell">
        {c.key || '—'}
      </span>
      <span className="app-ca-td-until" role="cell">
        {fmtCertDate(c.not_after, i18n.language)}
        <ExpiryBadge cert={c} compact />
        {!root.enabled && <span className="app-ca-badge">{t('trust.disabledBadge')}</span>}
      </span>
      <Tooltip title={c.fingerprint} placement="topLeft">
        <span className="app-ca-td-fp app-ca-mono" role="cell">
          {shortFingerprint(c.fingerprint)}
        </span>
      </Tooltip>
      <span className="app-ca-td-sw" role="cell">
        <Switch
          checked={root.enabled}
          onChange={(on) => onToggle(c.fingerprint, on)}
          aria-label={t('trust.trustSwitch', { name: c.name })}
        />
      </span>
    </div>
  );
}

/** Nothing for a certificate with time to spare; otherwise how long it has,
 *  or how long ago it ran out. */
function ExpiryBadge({ cert, compact = false }: { cert: CustomCa['cert']; compact?: boolean }) {
  const { t } = useTranslation();
  const e = expiryOf(cert);
  if (e.kind === 'expired') {
    return (
      <span className="app-ca-badge is-bad">
        {compact || e.days === 0 ? t('trust.expired') : t('trust.expiredAgo', { count: e.days })}
      </span>
    );
  }
  if (e.kind === 'soon') {
    return <span className="app-ca-badge is-warn">{t('trust.expiresIn', { count: e.days })}</span>;
  }
  if (e.kind === 'future') {
    return <span className="app-ca-badge is-warn">{t('trust.notYetValid')}</span>;
  }
  return null;
}
