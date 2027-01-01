/**
 * "Add root CA" — a certificate from pasted PEM, a file, or the chain a server
 * presents. Nothing reaches the store until the operator has seen what they
 * picked: each candidate is read by the backend first, and only CAs can be
 * ticked.
 */
import { Button, Checkbox, Grid, Input, Modal, Segmented, Typography } from 'antd';
import { CloudUploadOutlined, InfoCircleOutlined, WarningOutlined } from '@ant-design/icons';
import { useMutation } from '@tanstack/react-query';
import type { TFunction } from 'i18next';
import { useRef, useState } from 'react';
import type { DragEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { fmtCertDate } from '@/lib/certDate';
import { apiErrorMessage } from '@/api/errors';
import { AutoHeight } from '@/components/AutoHeight';
import type { InspectedCert } from '@/api/types';
import { cnOf, expiryOf, fileToPem, isExpired } from './trustCert';

export type AddMode = 'paste' | 'file' | 'server';

/** Certificates already read from a drop on the page, handed to the dialog so
 *  it opens on the picking step. */
export interface AddPreset {
  mode: AddMode;
  candidates: InspectedCert[];
}

/** Connect, handshake, read: two 8-second waits on the backend, plus a slow
 *  name lookup. Above the 15 s the panel allows a request by default. */
const FETCH_TIMEOUT = 30_000;

interface Props {
  open: boolean;
  mode: AddMode;
  preset: AddPreset | null;
  /** Fingerprints already in the store. */
  existing: ReadonlySet<string>;
  /** Saves; resolves false when the save failed (the page has said why). */
  onAdd: (pems: string[]) => Promise<boolean>;
  onClose: () => void;
}

export function AddCaModal({ open, mode, preset, existing, onAdd, onClose }: Props) {
  const { t } = useTranslation();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.sm;
  return (
    <Modal
      open={open}
      title={t('trust.addTitle')}
      onCancel={onClose}
      footer={null}
      // Every open starts clean: no stale address, no chain from last time.
      destroyOnHidden
      width={isMobile ? '100%' : 560}
      centered={!isMobile}
      style={isMobile ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 } : undefined}
      wrapClassName={isMobile ? 'app-modal-fullscreen' : undefined}
    >
      <AddBody
        initialMode={preset?.mode ?? mode}
        preset={preset}
        existing={existing}
        onAdd={onAdd}
        onClose={onClose}
      />
    </Modal>
  );
}

function AddBody({
  initialMode,
  preset,
  existing,
  onAdd,
  onClose,
}: {
  initialMode: AddMode;
  preset: AddPreset | null;
  existing: ReadonlySet<string>;
  onAdd: (pems: string[]) => Promise<boolean>;
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation();
  const [mode, setMode] = useState<AddMode>(initialMode);
  const [pemText, setPemText] = useState('');
  const [address, setAddress] = useState('');
  const [found, setFound] = useState<{ from: AddMode; certs: InspectedCert[] } | null>(
    preset ? { from: preset.mode, certs: preset.candidates } : null,
  );
  const [selected, setSelected] = useState<ReadonlySet<string>>(() =>
    preset ? defaultPick(preset.candidates, existing) : new Set(),
  );
  const [focus, setFocus] = useState<string | null>(() =>
    preset ? defaultFocus(preset.candidates, existing) : null,
  );
  const [error, setError] = useState<string | null>(null);
  const [adding, setAdding] = useState(false);
  const [dragOver, setDragOver] = useState(false);
  const fileInput = useRef<HTMLInputElement>(null);

  const show = (from: AddMode, certs: InspectedCert[]) => {
    setFound({ from, certs });
    setSelected(defaultPick(certs, existing));
    setFocus(defaultFocus(certs, existing));
    setError(null);
  };
  const fail = (err: unknown) => {
    setFound(null);
    setError(apiErrorMessage(err) ?? t('common.error'));
  };

  const inspect = useMutation({
    mutationFn: async ({ pem }: { pem: string; from: AddMode }) =>
      (await apiClient.post<InspectedCert[]>('/trust-store/inspect', { pem })).data,
    onSuccess: (certs, { from }) => show(from, certs),
    onError: fail,
  });
  const fetchChain = useMutation({
    mutationFn: async (addr: string) =>
      (
        await apiClient.post<InspectedCert[]>(
          '/trust-store/fetch',
          { address: addr },
          { timeout: FETCH_TIMEOUT },
        )
      ).data,
    onSuccess: (certs) => show('server', certs),
    onError: fail,
  });
  const busy = inspect.isPending || fetchChain.isPending;

  const readFiles = async (files: FileList | File[]) => {
    const list = Array.from(files);
    if (list.length === 0) return;
    try {
      const pems = await Promise.all(list.map(fileToPem));
      inspect.mutate({ pem: pems.join('\n'), from: 'file' });
    } catch {
      setFound(null);
      setError(t('trust.fileUnreadable'));
    }
  };
  const onDrop = (e: DragEvent<HTMLElement>) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files.length > 0) {
      void readFiles(e.dataTransfer.files);
      return;
    }
    const text = e.dataTransfer.getData('text/plain').trim();
    if (text) inspect.mutate({ pem: text, from: 'file' });
  };

  const switchMode = (next: AddMode) => {
    setMode(next);
    setError(null);
    // A chain belongs to the source it came from; another source starts over.
    if (found && found.from !== next) {
      setFound(null);
      setSelected(new Set());
      setFocus(null);
    }
  };

  const toggle = (c: InspectedCert) => {
    setFocus(c.cert.fingerprint);
    if (!selectable(c, existing)) return;
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(c.cert.fingerprint)) next.delete(c.cert.fingerprint);
      else next.add(c.cert.fingerprint);
      return next;
    });
  };

  const add = async () => {
    if (!found || selected.size === 0) return;
    setAdding(true);
    const pems = found.certs
      .filter((c) => selected.has(c.cert.fingerprint))
      .map((c) => c.pem);
    const ok = await onAdd(pems);
    setAdding(false);
    if (ok) onClose();
  };

  const focused = found?.certs.find((c) => c.cert.fingerprint === focus) ?? null;
  const lang = i18n.language;

  return (
    <div className="app-ca-add">
      <Segmented<AddMode>
        block
        value={mode}
        onChange={switchMode}
        options={[
          { label: t('trust.modePaste'), value: 'paste' },
          { label: t('trust.modeFile'), value: 'file' },
          { label: t('trust.modeServer'), value: 'server' },
        ]}
      />

      <AutoHeight>
        <div key={mode} className="app-page-fade app-ca-add-stack">
          {mode === 'paste' && (
            <div className="app-ca-add-field">
              <label htmlFor="ca-pem" className="app-ca-add-label">
                {t('trust.pemLabel')}
              </label>
              <Input.TextArea
                id="ca-pem"
                className="app-ca-mono"
                value={pemText}
                placeholder="-----BEGIN CERTIFICATE-----"
                autoSize={{ minRows: 5, maxRows: 12 }}
                spellCheck={false}
                onChange={(e) => setPemText(e.target.value)}
                onPaste={(e) => {
                  // Pasting is the whole gesture: read it straight away rather
                  // than make the operator find a second button.
                  const text = e.clipboardData.getData('text/plain').trim();
                  if (text.includes('-----BEGIN')) {
                    window.setTimeout(() => inspect.mutate({ pem: text, from: 'paste' }), 0);
                  }
                }}
              />
              <div className="app-ca-add-row-end">
                <span className="app-ca-add-hint">{t('trust.pemHint')}</span>
                <Button
                  onClick={() => inspect.mutate({ pem: pemText, from: 'paste' })}
                  disabled={!pemText.trim()}
                  loading={inspect.isPending}
                >
                  {t('trust.read')}
                </Button>
              </div>
            </div>
          )}

          {mode === 'file' && (
            <div className="app-ca-add-field">
              <button
                type="button"
                className={`app-ca-drop app-ca-drop-tall${dragOver ? ' is-drag' : ''}`}
                onClick={() => fileInput.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragOver(true);
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={onDrop}
                disabled={busy}
              >
                <span className="app-ca-drop-ic" aria-hidden="true">
                  <CloudUploadOutlined />
                </span>
                <span className="app-ca-drop-main">{t('trust.fileDrop')}</span>
                <span className="app-ca-drop-sub">{t('trust.fileDropSub')}</span>
              </button>
              <input
                ref={fileInput}
                type="file"
                multiple
                accept=".pem,.crt,.cer,.der,.ca-bundle"
                hidden
                onChange={(e) => {
                  if (e.target.files) void readFiles(e.target.files);
                  e.target.value = '';
                }}
              />
            </div>
          )}

          {mode === 'server' && (
            <div className="app-ca-add-field">
              <label htmlFor="ca-host" className="app-ca-add-label">
                {t('trust.serverLabel')}
              </label>
              <div className="app-ca-add-inline">
                <Input
                  id="ca-host"
                  className="app-ca-mono"
                  value={address}
                  placeholder="example.com:443"
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => setAddress(e.target.value)}
                  onPressEnter={() => address.trim() && fetchChain.mutate(address.trim())}
                />
                <Button
                  type="primary"
                  onClick={() => fetchChain.mutate(address.trim())}
                  disabled={!address.trim()}
                  loading={fetchChain.isPending}
                >
                  {t('trust.fetch')}
                </Button>
              </div>
              <span className="app-ca-add-hint">{t('trust.serverHint')}</span>
            </div>
          )}

          {error && (
            <div className="app-ca-note is-error" role="alert">
              <WarningOutlined aria-hidden="true" />
              <span>{error}</span>
            </div>
          )}

          {found && found.from === mode && (
            <>
              <div className="app-ca-add-field">
                <div className="app-ca-add-head">
                  <span className="app-ca-add-label">
                    {found.from === 'server'
                      ? t('trust.chainFromServer')
                      : found.from === 'file'
                        ? t('trust.chainInFile')
                        : t('trust.chainFound')}
                  </span>
                  <span className="app-ca-add-hint">
                    {t('trust.certCount', { count: found.certs.length })}
                  </span>
                </div>
                <div className="app-ca-picks">
                  {found.certs.map((c) => {
                    const fp = c.cert.fingerprint;
                    const can = selectable(c, existing);
                    return (
                      <div
                        key={fp}
                        className={`app-ca-pick${selected.has(fp) ? ' is-on' : ''}${
                          can ? '' : ' is-off'
                        }${focus === fp ? ' is-focus' : ''}`}
                        onClick={() => toggle(c)}
                      >
                        <Checkbox
                          checked={selected.has(fp)}
                          disabled={!can}
                          onClick={(e) => e.stopPropagation()}
                          onChange={() => toggle(c)}
                          aria-label={c.cert.name}
                        />
                        <span className="app-ca-pick-text">
                          <span className="app-ca-pick-name">{c.cert.name}</span>
                          <span className="app-ca-pick-sub">{roleLine(c, t)}</span>
                        </span>
                        <PickBadge cert={c} existing={existing} />
                      </div>
                    );
                  })}
                </div>
              </div>

              {focused && (
                <dl className="app-ca-detail">
                  <dt>{t('trust.dSubject')}</dt>
                  <dd>{focused.cert.subject || '—'}</dd>
                  <dt>{t('trust.dIssuer')}</dt>
                  <dd>
                    {focused.cert.self_signed ? t('trust.dIssuerSelf') : focused.cert.issuer}
                  </dd>
                  <dt>{t('trust.dValid')}</dt>
                  <dd>
                    {fmtCertDate(focused.cert.not_before, lang)} —{' '}
                    {fmtCertDate(focused.cert.not_after, lang)}
                    <ExpiryNote cert={focused} />
                  </dd>
                  <dt>{t('trust.dKey')}</dt>
                  <dd>{focused.cert.key || '—'}</dd>
                  <dt>{t('trust.dPurpose')}</dt>
                  <dd>{focused.cert.is_ca ? t('trust.dPurposeCa') : t('trust.dPurposeLeaf')}</dd>
                  <dt>SHA-256</dt>
                  <dd>
                    <Typography.Text className="app-ca-mono app-ca-fp-full" copyable>
                      {focused.cert.fingerprint}
                    </Typography.Text>
                  </dd>
                </dl>
              )}

              {found.certs.every((c) => !c.cert.is_ca) && (
                <div className="app-ca-note is-info" role="note">
                  <InfoCircleOutlined aria-hidden="true" />
                  <span>
                    {found.from === 'server' ? t('trust.noCaInChain') : t('trust.noCaInPem')}
                  </span>
                </div>
              )}

              {found.from === 'server' && (
                <div className="app-ca-note" role="note">
                  <WarningOutlined aria-hidden="true" />
                  <span>{t('trust.serverWarn')}</span>
                </div>
              )}
            </>
          )}
        </div>
      </AutoHeight>

      <div className="app-ca-add-foot">
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button
          type="primary"
          onClick={() => void add()}
          disabled={!found || selected.size === 0}
          loading={adding}
        >
          {selected.size > 1
            ? t('trust.addSelectedMany', { count: selected.size })
            : t('trust.addSelected')}
        </Button>
      </div>
    </div>
  );
}

function selectable(c: InspectedCert, existing: ReadonlySet<string>): boolean {
  return c.cert.is_ca && !existing.has(c.cert.fingerprint);
}

/** Every CA the store does not hold yet, unless it has expired: trusting an
 *  expired root does nothing, so it is left for the operator to tick. */
function defaultPick(certs: InspectedCert[], existing: ReadonlySet<string>): ReadonlySet<string> {
  return new Set(
    certs
      .filter((c) => selectable(c, existing) && !isExpired(c.cert))
      .map((c) => c.cert.fingerprint),
  );
}

/** The details open on the first certificate worth adding — on a server's
 *  chain that is the CA, not the leaf the server shows first. */
function defaultFocus(certs: InspectedCert[], existing: ReadonlySet<string>): string | null {
  return (certs.find((c) => selectable(c, existing)) ?? certs[0])?.cert.fingerprint ?? null;
}

function roleLine(c: InspectedCert, t: TFunction): string {
  const issuer = cnOf(c.cert.issuer);
  if (!c.cert.is_ca) return t('trust.roleLeaf', { issuer });
  if (c.cert.self_signed) return t('trust.roleRoot');
  return t('trust.roleIntermediate', { issuer });
}

function PickBadge({ cert, existing }: { cert: InspectedCert; existing: ReadonlySet<string> }) {
  const { t } = useTranslation();
  if (existing.has(cert.cert.fingerprint)) {
    return <span className="app-ca-badge">{t('trust.badgeHave')}</span>;
  }
  if (!cert.cert.is_ca) return <span className="app-ca-badge">{t('trust.badgeNotCa')}</span>;
  if (isExpired(cert.cert)) {
    return <span className="app-ca-badge is-bad">{t('trust.badgeExpired')}</span>;
  }
  return <span className="app-ca-badge is-good">{t('trust.badgeFits')}</span>;
}

function ExpiryNote({ cert }: { cert: InspectedCert }) {
  const { t } = useTranslation();
  const e = expiryOf(cert.cert);
  if (e.kind === 'soon') {
    return <span className="app-ca-warn"> · {t('trust.daysLeft', { count: e.days })}</span>;
  }
  if (e.kind === 'expired') {
    return <span className="app-ca-bad"> · {t('trust.expired')}</span>;
  }
  if (e.kind === 'future') {
    return <span className="app-ca-warn"> · {t('trust.notYetValid')}</span>;
  }
  return null;
}
