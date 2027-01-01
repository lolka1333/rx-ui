//! TLS security tab — multi-cert array editor + transport-level knobs.
//!
//! Each cert entry is an inline PEM blob (stored verbatim in the panel DB, so
//! backups are self-contained), files on the server that the core re-reads every
//! hour (rotation is someone else's job — certbot, vault-agent, etc.), or a
//! Let's Encrypt certificate the panel gets and renews itself. Per-cert we
//! surface `usage` / OCSP stapling / chain-build / one-time-loading knobs which
//! mirror xray's `Certificate` proto.
//!
//! Top-level knobs cover the full operator-relevant surface of xray's
//! `tls::Config`: server-name override, ALPN, min/max version, cipher
//! suites (TLS 1.2), session-resumption, reject-unknown-SNI, ECH server
//! keys, master-key-log.

import {
  App,
  Button,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Radio,
  Select,
  Switch,
  Tooltip,
  Typography,
} from 'antd';
import {
  DeleteOutlined,
  PlusOutlined,
  QuestionCircleOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
} from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { firstPemCert, pemRule } from '@/lib/pem';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { fmtCertDate } from '@/lib/certDate';
import { useApiScope } from '@/api/scope';
import type {
  AcmeCert,
  EchKeyBundle,
  TlsCertificate,
  TlsCertSource,
  TlsCertUsage,
} from '@/api/types';
import { FINGERPRINT_OPTIONS, fingerprintRule } from '../helpers';
import { ChipGroup, Section } from '../widgets';
import { isFilledCert } from '../form/adapters';
import type { FormValues } from '../form/types';
import { ACME_CERTS_KEY, acmeErrorText, issueAcme } from './acme';
import { IssueCertModal, type IssuedCert } from './IssueCertModal';

// h3 is exclusive: xray's splithttp hub only spins up a QUIC listener
// when ALPN is exactly ["h3"] — `len == 1 && [0] == "h3"` in
// `splithttp.Hub.Start`. Combining h3 with h2 or http/1.1 falls back to
// TCP/H2, so we surface h3 alongside the others and let the operator
// pick one mode.
const ALPN_OPTIONS = [
  { value: 'h3', label: 'h3 (HTTP/3 — QUIC)' },
  { value: 'h2', label: 'h2 (HTTP/2)' },
  { value: 'http/1.1', label: 'http/1.1' },
];

// Cipher-suite whitelist xray accepts. xray resolves names through Go's
// `tls.CipherSuites()` (crypto/tls returns all non-insecure suites —
// both TLS 1.2 AEADs/CBC and the three fixed TLS 1.3 suites). Order in
// this dropdown is xray's own preference order copied from Go's
// `cipherSuitesPreferenceOrder` so the most sensible defaults sort to
// the top. TLS 1.3 suites are listed in a separate group — see
// `tlsCipherSuites13GroupLabel` i18n key — because Go's stdlib ignores
// CipherSuites for TLS 1.3; xray accepts them but they won't take effect.
const CIPHER_SUITE_GROUPS = [
  {
    label: 'TLS 1.2 — ECDHE AEAD',
    values: [
      'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256',
      'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
      'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384',
      'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384',
      'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256',
      'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256',
    ],
  },
  {
    label: 'TLS 1.2 — ECDHE CBC',
    values: [
      'TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA',
      'TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA',
      'TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA',
      'TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA',
    ],
  },
  {
    label: 'TLS 1.2 — RSA-only (no PFS)',
    values: [
      'TLS_RSA_WITH_AES_128_GCM_SHA256',
      'TLS_RSA_WITH_AES_256_GCM_SHA384',
      'TLS_RSA_WITH_AES_128_CBC_SHA',
      'TLS_RSA_WITH_AES_256_CBC_SHA',
    ],
  },
] as const;

const TLS13_SUITES = [
  'TLS_AES_128_GCM_SHA256',
  'TLS_AES_256_GCM_SHA384',
  'TLS_CHACHA20_POLY1305_SHA256',
] as const;

const CURVE_OPTIONS = [
  { value: 'X25519', label: 'X25519' },
  { value: 'X25519MLKEM768', label: 'X25519MLKEM768 (post-quantum)' },
  { value: 'P-256', label: 'P-256 (secp256r1)' },
  { value: 'P-384', label: 'P-384' },
  { value: 'P-521', label: 'P-521' },
];

const certPinKey = (pem: string | null) => ['cert-pin', pem] as const;

/** A certificate row with the usual settings: a server certificate, and one in
 *  files is re-read, so a renewed one is picked up. */
const certRow = (source: TlsCertSource, cert: string, key: string): TlsCertificate => ({
  source,
  cert,
  key,
  usage: 'encipherment',
  ocsp_stapling: 0,
  build_chain: false,
  one_time_loading: false,
});

export function TlsTab() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const { key } = useApiScope();
  const form = Form.useFormInstance<FormValues>();
  // Read the current TLS `server_name` so the ECH keygen's `public_name`
  // matches whatever the operator is exposing. Falls back to xray's own
  // default (`cloudflare-ech.com`) on the backend when empty.
  const tlsServerName = (Form.useWatch('tls_server_name', form) ?? '') as string;
  // Both halves of the keypair go straight into form values — the
  // private `ech_server_keys` is what xray reads, the public
  // `ech_config_list` rides along in the share-link's `ech=` param so
  // operators don't have to ship it out of band.
  const echKeygen = useMutation({
    mutationFn: async (sn: string) =>
      (
        await apiClient.post<EchKeyBundle>('/keygen/ech', undefined, {
          params: sn ? { server_name: sn } : {},
        })
      ).data,
    onSuccess: (bundle) => {
      form.setFieldValue('tls_ech_server_keys', bundle.ech_server_keys);
      form.setFieldValue('tls_ech_config_list', bundle.ech_config_list);
      message.success(t('inbounds.tlsEchGenerated'));
    },
    onError: (err: unknown) =>
      message.error(apiErrorMessage(err) ?? t('inbounds.tlsEchGenerateError')),
  });

  // A certificate on demand: self-signed or from Let's Encrypt. Asked of the
  // server the inbound is on: with no SNI the self-signed one names its
  // address, and Let's Encrypt checks the domain by calling on that server.
  // `preserve` here and in the rows: a Let's Encrypt row has no fields of its
  // own, and an ordinary watch sees only what some field is bound to.
  const certs = Form.useWatch('tls_certificates', { form, preserve: true }) as
    | TlsCertificate[]
    | undefined;
  const selfSigned = Boolean(Form.useWatch('tls_self_signed', form));
  const [issuing, setIssuing] = useState(false);
  const hasCert = (certs ?? []).some((c) => Boolean(c?.cert?.trim()));
  // The certificate the links speak for.
  const main = certs?.find(isFilledCert);
  const fromCa = main?.source === 'acme';
  const onIssued = (result: IssuedCert) => {
    setIssuing(false);
    const row =
      result.kind === 'self'
        ? certRow('inline', result.cert.certificate, result.cert.key)
        : certRow('acme', result.issued.cert.domain, '');
    // In place of the main one; the others stay.
    const rows = (form.getFieldValue('tls_certificates') ?? []) as TlsCertificate[];
    const at = Math.max(0, rows.findIndex(isFilledCert));
    form.setFieldValue('tls_certificates', [...rows.slice(0, at), row, ...rows.slice(at + 1)]);
    form.setFieldValue('tls_self_signed', result.kind === 'self');
    if (result.kind === 'self') {
      const pem = firstPemCert(result.cert.certificate);
      qc.setQueryData(certPinKey(pem), result.cert.pin_sha256);
      message.success(t('inbounds.tlsCertGenerated'));
      return;
    }
    // Clients have to ask for the very name it was issued for.
    form.setFieldValue('tls_server_name', result.issued.cert.domain);
    void qc.invalidateQueries({ queryKey: key(...ACME_CERTS_KEY) });
    message.success(
      t(result.issued.reused ? 'inbounds.tlsAcmeReused' : 'inbounds.tlsCertGenerated'),
    );
  };

  const tlsVerOpts = useMemo(
    () => [
      { value: '', label: t('inbounds.tlsVersionDefault') },
      { value: '1.2', label: 'TLS 1.2' },
      { value: '1.3', label: 'TLS 1.3' },
    ],
    [t],
  );
  const cipherSuiteOpts = useMemo(
    () => [
      ...CIPHER_SUITE_GROUPS.map((g) => ({
        label: g.label,
        options: g.values.map((v) => ({ value: v, label: v })),
      })),
      {
        label: t('inbounds.tlsCipherSuites13GroupLabel'),
        options: TLS13_SUITES.map((v) => ({ value: v, label: v })),
      },
    ],
    [t],
  );
  const usageOpts = useMemo(
    () => [
      { value: 'encipherment', label: t('inbounds.tlsCertUsageEncipherment') },
      { value: 'verify', label: t('inbounds.tlsCertUsageVerify') },
      { value: 'issue', label: t('inbounds.tlsCertUsageIssue') },
    ],
    [t],
  );
  return (
    <>
      <Form.List name="tls_certificates">
        {(fields, { add, remove }) => (
          <>
            {fields.length === 0 && (
              <Typography.Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 8 }}>
                {t('inbounds.tlsCertificatesEmpty')}
              </Typography.Text>
            )}
            {fields.map((field) => (
              <CertificateRow
                key={field.key}
                name={field.name}
                onRemove={() => remove(field.name)}
                usageOpts={usageOpts}
              />
            ))}
            <Form.Item>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <Button
                  type="dashed"
                  onClick={() => add(certRow('inline', '', ''))}
                  icon={<PlusOutlined />}
                  style={{ flex: 1 }}
                >
                  {t('inbounds.tlsAddCertificate')}
                </Button>
                <Button
                  type="dashed"
                  icon={<SafetyCertificateOutlined />}
                  onClick={() => setIssuing(true)}
                  style={{ flex: 1 }}
                >
                  {t('inbounds.tlsCertGenerate')}
                </Button>
              </div>
            </Form.Item>
          </>
        )}
      </Form.List>
      <IssueCertModal
        open={issuing}
        serverName={tlsServerName.trim()}
        replaces={hasCert}
        fromCa={fromCa}
        onIssued={onIssued}
        onClose={() => setIssuing(false)}
      />

      <Form.Item
        name="tls_self_signed"
        label={t('inbounds.tlsSelfSigned')}
        tooltip={t('inbounds.tlsSelfSignedTooltip')}
        valuePropName="checked"
        hidden={fromCa}
      >
        <Switch size="small" />
      </Form.Item>
      {main && selfSigned && !fromCa && <CertPin cert={main} />}

      <Form.Item
        name="tls_server_name"
        label={t('inbounds.tlsServerName')}
        tooltip={t('inbounds.tlsServerNameTooltip')}
      >
        <Input placeholder="vless.example.com" />
      </Form.Item>
      <Form.Item
        name="tls_alpn"
        label={t('inbounds.tlsAlpn')}
        tooltip={t('inbounds.tlsAlpnTooltip')}
      >
        <ChipGroup options={ALPN_OPTIONS} />
      </Form.Item>
      <Form.Item
        name="tls_fingerprint"
        label={t('inbounds.fingerprint')}
        tooltip={t('inbounds.tlsFingerprintTooltip')}
        rules={[fingerprintRule(t('inbounds.fingerprintUnknown'))]}
      >
        <Select options={FINGERPRINT_OPTIONS} />
      </Form.Item>
      <div style={{ display: 'flex', columnGap: 12, rowGap: 0, flexWrap: 'wrap' }}>
        <Form.Item
          name="tls_min_version"
          label={t('inbounds.tlsMinVersion')}
          style={{ marginBottom: 12, minWidth: 180 }}
        >
          <Select options={tlsVerOpts} />
        </Form.Item>
        <Form.Item
          name="tls_max_version"
          label={t('inbounds.tlsMaxVersion')}
          tooltip={t('inbounds.tlsMaxVersionTooltip')}
          style={{ marginBottom: 12, minWidth: 180 }}
        >
          <Select options={tlsVerOpts} />
        </Form.Item>
      </div>
      <Form.Item
        name="tls_reject_unknown_sni"
        label={t('inbounds.tlsRejectUnknownSni')}
        tooltip={t('inbounds.tlsRejectUnknownSniTooltip')}
        valuePropName="checked"
      >
        <Switch size="small" />
      </Form.Item>

      {/* Advanced TLS — cipher suites, session resumption, ECH, key-log.
          Tucked behind a collapse because the defaults are sane for the
          vast majority of operators and the form's main panel should
          stay short. */}
      <Section itemKey="tlsAdvanced" labelKey="inbounds.tlsAdvancedSection">
        <Form.Item
          name="tls_enable_session_resumption"
          label={t('inbounds.tlsEnableSessionResumption')}
          tooltip={t('inbounds.tlsEnableSessionResumptionTooltip')}
          valuePropName="checked"
        >
          <Switch size="small" />
        </Form.Item>
        <Form.Item
          name="tls_cipher_suites"
          label={t('inbounds.tlsCipherSuites')}
          tooltip={t('inbounds.tlsCipherSuitesTooltip')}
        >
          <Select
            mode="multiple"
            allowClear
            placeholder={t('inbounds.tlsCipherSuitesPlaceholder')}
            options={cipherSuiteOpts}
            showSearch={{ optionFilterProp: 'label' }}
            style={{ width: '100%' }}
          />
        </Form.Item>
        {/* ECH server keys + on-demand generator. The "Generate" button
            calls `POST /api/keygen/ech` which shells out to
            `xray tls ech --serverName <tls_server_name>` — same binary
            xray will use at handshake time, so we get bit-for-bit
            compatibility instead of replicating the ECHConfig wire
            format in Rust. On success we drop the base64 server-keys
            into the textarea; the matching public `ech_config_list`
            is registered hidden so it rides through to save. */}
        <Form.Item
          name="tls_ech_server_keys"
          label={
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 8 }}>
              {t('inbounds.tlsEchServerKeys')}
              <Button
                size="small"
                type="link"
                loading={echKeygen.isPending}
                onClick={() => echKeygen.mutate(tlsServerName)}
                style={{ padding: 0, height: 'auto', fontSize: 12 }}
              >
                {t('inbounds.tlsEchGenerate')}
              </Button>
            </span>
          }
          tooltip={t('inbounds.tlsEchServerKeysTooltip')}
        >
          <Input.TextArea
            rows={3}
            placeholder={t('inbounds.tlsEchServerKeysPlaceholder')}
            style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
          />
        </Form.Item>
        {/* `ech_config_list` is registered as a hidden Form.Item so the
            value the Generate button populated survives form re-mounts
            and rides through to save. The visible copy-block is gone:
            the public ECH bytes now travel inside the share-link's
            `ech=` param — no manual distribution step. */}
        <Form.Item name="tls_ech_config_list" hidden noStyle>
          <Input type="hidden" />
        </Form.Item>
        <Form.Item
          name="tls_master_key_log"
          label={t('inbounds.tlsMasterKeyLog')}
          tooltip={t('inbounds.tlsMasterKeyLogTooltip')}
        >
          <Input placeholder="/var/log/xray/sslkey.log" />
        </Form.Item>
        {/* TLS 1.3 curve preferences — ordered list (first match wins).
            Select mode="multiple" preserves selection order in the returned
            value, which is exactly what xray wants. */}
        <Form.Item
          name="tls_curve_preferences"
          label={t('inbounds.tlsCurvePreferences')}
          tooltip={t('inbounds.tlsCurvePreferencesTooltip')}
          style={{ marginBottom: 0 }}
        >
          <Select
            mode="tags"
            placeholder={t('inbounds.tlsCurvePreferencesPlaceholder')}
            options={CURVE_OPTIONS}
            tokenSeparators={[',']}
          />
        </Form.Item>
      </Section>
    </>
  );
}

/**
 * The pin of a self-signed certificate: what share links hand to clients, and
 * what an outbound on another server is set to by hand. It is derived from the
 * certificate, so a new pin means a new certificate.
 *
 * Read off the certificate in the form, saved or not, by the same backend
 * function the links use; one given as a path is read on the inbound's server.
 */
function CertPin({ cert }: { cert: TlsCertificate }) {
  const { t } = useTranslation();
  const { base } = useApiScope();
  const isPath = cert.source === 'path';
  const path = cert.cert.trim();
  // A path is typed by hand: wait for a pause before reading the file.
  const [settledPath, setSettledPath] = useState(path);
  useEffect(() => {
    const id = setTimeout(() => setSettledPath(path), 400);
    return () => clearTimeout(id);
  }, [path]);
  const from = isPath ? settledPath : firstPemCert(cert.cert);
  const { data: pin, isFetching } = useQuery({
    queryKey: isPath ? ['cert-pin', base, from] : certPinKey(from),
    queryFn: async () =>
      (
        await apiClient.post<string | null>(
          `${isPath ? base : ''}/keygen/cert-pin`,
          certRow(cert.source, from ?? '', ''),
        )
      ).data,
    enabled: Boolean(from),
    // A file may change behind the path; a PEM is what it is.
    staleTime: isPath ? 0 : Infinity,
  });
  return (
    <Form.Item
      label={t('inbounds.tlsCertPin')}
      tooltip={t('inbounds.tlsCertPinTooltip')}
      htmlFor="tls-cert-pin"
    >
      <Input
        id="tls-cert-pin"
        readOnly
        value={pin ?? ''}
        status={!pin && !isFetching ? 'warning' : undefined}
        placeholder={isFetching ? '' : t('inbounds.tlsCertPinUnreadable')}
        style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
        suffix={pin ? <Typography.Text copyable={{ text: pin }} /> : undefined}
      />
    </Form.Item>
  );
}

interface CertificateRowProps {
  name: number;
  onRemove: () => void;
  usageOpts: Array<{ value: string; label: string }>;
}

/**
 * One row of the TLS certificate array. Lives in its own component so
 * `Form.useWatch` on the entry-local `source` field re-renders just this
 * row (not the whole TlsTab) when the operator toggles inline ↔ path.
 *
 * The source toggle drives the cert/key input shape:
 *   * `inline` — multi-line `Input.TextArea` with a PEM-shape regex
 *                validator (catches "I pasted my SSH key by mistake"
 *                — without being strict enough to reject odd headers
 *                like `BEGIN ENCRYPTED PRIVATE KEY`).
 *   * `path`   — single-line `Input` with a hint about chmod + the
 *                fact that xray needs read access at the configured
 *                user, not the panel's user.
 */
function CertificateRow({ name, onRemove, usageOpts }: CertificateRowProps) {
  const { t } = useTranslation();
  const form = Form.useFormInstance();
  const source =
    (Form.useWatch(['tls_certificates', name, 'source'], { form, preserve: true }) as
      | TlsCertSource
      | undefined) ?? 'inline';
  const isInline = source === 'inline';
  // The core builds a chain only for certificates it issues on the fly
  // from this one; on any other usage the switch would do nothing.
  const isIssuer =
    (Form.useWatch(['tls_certificates', name, 'usage'], form) as TlsCertUsage | undefined) ===
    'issue';
  const isAcme = source === 'acme';
  return (
    <div
      style={{
        border: '1px solid var(--ant-color-border-secondary, rgba(0,0,0,0.08))',
        borderRadius: 8,
        padding: 14,
        marginBottom: 12,
        background: 'var(--ant-color-fill-quaternary, rgba(0,0,0,0.02))',
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 8,
          marginBottom: isAcme ? 6 : 14,
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12, minWidth: 22 }}>
          #{name + 1}
        </Typography.Text>
        {isAcme ? (
          <Typography.Text strong>Let&apos;s Encrypt</Typography.Text>
        ) : (
          <>
            <Form.Item name={[name, 'source']} noStyle>
              <Radio.Group
                options={[
                  { value: 'inline', label: t('inbounds.tlsCertSourceInline') },
                  { value: 'path', label: t('inbounds.tlsCertSourcePath') },
                ]}
                optionType="button"
                size="small"
              />
            </Form.Item>
            <Tooltip title={t('inbounds.tlsCertSourceTooltip')}>
              <QuestionCircleOutlined style={{ opacity: 0.45, fontSize: 13, cursor: 'help' }} />
            </Tooltip>
          </>
        )}
        <div style={{ flex: 1 }} />
        <Button
          type="text"
          danger
          size="small"
          icon={<DeleteOutlined />}
          onClick={onRemove}
          aria-label={t('inbounds.tlsRemoveCertificate')}
        />
      </div>
      {isAcme ? (
        <AcmeStatus name={name} />
      ) : (
        <>
          <PemField
            name={[name, 'cert']}
            label={isInline ? t('inbounds.tlsCertPem') : t('inbounds.tlsCertPath')}
            tooltip={isInline ? t('inbounds.tlsCertPemTooltip') : t('inbounds.tlsCertPathTooltip')}
            invalidMessage={t('inbounds.tlsCertPemInvalid')}
            inlinePlaceholder={'-----BEGIN CERTIFICATE-----\nMIIDxz...\n-----END CERTIFICATE-----'}
            pathPlaceholder="/etc/letsencrypt/live/example.com/fullchain.pem"
            isInline={isInline}
          />
          <PemField
            name={[name, 'key']}
            label={isInline ? t('inbounds.tlsKeyPem') : t('inbounds.tlsKeyPath')}
            tooltip={isInline ? t('inbounds.tlsKeyPemTooltip') : t('inbounds.tlsKeyPathTooltip')}
            invalidMessage={t('inbounds.tlsKeyPemInvalid')}
            inlinePlaceholder={'-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----'}
            pathPlaceholder="/etc/letsencrypt/live/example.com/privkey.pem"
            isInline={isInline}
          />
          <div style={{ display: 'flex', columnGap: 12, rowGap: 0, flexWrap: 'wrap' }}>
            <Form.Item
              name={[name, 'usage']}
              label={t('inbounds.tlsCertUsage')}
              tooltip={t('inbounds.tlsCertUsageTooltip')}
              style={{ marginBottom: 12, minWidth: 180 }}
            >
              <Select options={usageOpts} size="small" />
            </Form.Item>
            <Form.Item
              name={[name, 'ocsp_stapling']}
              label={t('inbounds.tlsOcspStapling')}
              tooltip={t('inbounds.tlsOcspStaplingTooltip')}
              style={{ marginBottom: 12, minWidth: 160 }}
            >
              <InputNumber min={0} placeholder="0" size="small" />
            </Form.Item>
            {isIssuer && (
              <Form.Item
                name={[name, 'build_chain']}
                label={t('inbounds.tlsBuildChain')}
                tooltip={t('inbounds.tlsBuildChainTooltip')}
                valuePropName="checked"
              >
                <Switch size="small" />
              </Form.Item>
            )}
            {/* one_time_loading hidden when source=inline (it's forced true
                by the backend — no file to watch). Surface only for path. */}
            {!isInline && (
              <Form.Item
                name={[name, 'one_time_loading']}
                label={t('inbounds.tlsOneTimeLoading')}
                tooltip={t('inbounds.tlsOneTimeLoadingTooltip')}
                valuePropName="checked"
              >
                <Switch size="small" />
              </Form.Item>
            )}
          </div>
        </>
      )}
    </div>
  );
}

/** What there is to say about a Let's Encrypt certificate: whose it is, how long
 *  it has, and whether renewing it went wrong. Nothing in it is typed in; the
 *  button is for not waiting until the panel renews it on its own. */
function AcmeStatus({ name }: { name: number }) {
  const { t, i18n } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const { base, key, node } = useApiScope();
  const form = Form.useFormInstance<FormValues>();
  const domain = Form.useWatch(['tls_certificates', name, 'cert'], { form, preserve: true }) as
    | string
    | undefined;
  const { data: held, dataUpdatedAt } = useQuery({
    queryKey: key(...ACME_CERTS_KEY),
    queryFn: async () => (await apiClient.get<AcmeCert[]>(`${base}/acme/certs`)).data,
  });
  const cert = held?.find((c) => c.domain === domain);
  const date = cert && fmtCertDate(cert.not_after, i18n.language);
  const expired = cert !== undefined && cert.not_after * 1000 < dataUpdatedAt;
  const renew = useMutation({
    mutationFn: () => issueAcme(base, { domain: domain ?? '', anew: true }),
    onSuccess: () => {
      // Not returned: it is a promise of the message closing, and would be waited for.
      void message.success(t(cert ? 'inbounds.tlsAcmeRenewed' : 'inbounds.tlsCertGenerated'), 6);
    },
    onSettled: () => qc.invalidateQueries({ queryKey: key(...ACME_CERTS_KEY) }),
  });
  // What went wrong just now, or else when the panel last tried.
  const failure = renew.isPending
    ? undefined
    : renew.error
      ? acmeErrorText(renew.error, Boolean(node), t)
      : cert?.last_error;
  return (
    <div style={{ overflowWrap: 'anywhere' }}>
      <div>{domain}</div>
      {cert && (
        <Typography.Text
          type={expired ? 'danger' : 'secondary'}
          style={{ display: 'block', fontSize: 12 }}
        >
          {t(expired ? 'inbounds.tlsAcmeExpired' : 'inbounds.tlsAcmeValid', { date })}
        </Typography.Text>
      )}
      {held && !cert && (
        <Typography.Text type="danger" style={{ display: 'block', fontSize: 12 }}>
          {t('inbounds.tlsAcmeMissing')}
        </Typography.Text>
      )}
      {failure && (
        <Typography.Paragraph type="danger" style={{ fontSize: 12, margin: '4px 0 0' }}>
          {t(cert ? 'inbounds.tlsAcmeRenewFailed' : 'inbounds.tlsAcmeIssueFailed', {
            error: failure,
          })}
        </Typography.Paragraph>
      )}
      {held && (
        // Asked about only while the certificate is fine: then it is a whim, and
        // there are few of them to spend.
        <Popconfirm
          title={t('inbounds.tlsAcmeRenewConfirm')}
          description={<div style={{ maxWidth: 300 }}>{t('inbounds.tlsAcmeRenewLimit')}</div>}
          disabled={!cert || expired || Boolean(failure) || renew.isPending}
          okText={t('inbounds.tlsAcmeRenew')}
          cancelText={t('common.cancel')}
          onConfirm={() => renew.mutate()}
        >
          <Button
            size="small"
            icon={<ReloadOutlined />}
            loading={renew.isPending}
            onClick={!cert || expired || failure ? () => renew.mutate() : undefined}
            style={{ marginTop: 10 }}
          >
            {t(cert ? 'inbounds.tlsAcmeRenew' : 'inbounds.tlsIssueRun')}
          </Button>
        </Popconfirm>
      )}
    </div>
  );
}

interface PemFieldProps {
  name: (string | number)[];
  label: string;
  tooltip: string;
  invalidMessage: string;
  inlinePlaceholder: string;
  pathPlaceholder: string;
  isInline: boolean;
}

/** Shared cert/key field — same shape twice in `CertificateRow` and the
 *  inline-vs-path branching is identical for both. */
function PemField({
  name,
  label,
  tooltip,
  invalidMessage,
  inlinePlaceholder,
  pathPlaceholder,
  isInline,
}: PemFieldProps) {
  return (
    <Form.Item
      name={name}
      label={label}
      tooltip={tooltip}
      rules={isInline ? [pemRule(invalidMessage)] : []}
    >
      {isInline ? (
        <Input.TextArea
          rows={5}
          placeholder={inlinePlaceholder}
          style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
        />
      ) : (
        <Input placeholder={pathPlaceholder} />
      )}
    </Form.Item>
  );
}
