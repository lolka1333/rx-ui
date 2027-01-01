//! FinalMask tab — wire-level last-stage obfuscation that wraps socket
//! bytes after TLS / Reality completes. Among the variants:
//!   * `sudoku`   — TCP + UDP, password-protected lookup + ASCII
//!                  entropy + variable padding
//!   * `tsudoku`  — TCP + UDP, UUID-keyed; the one cores since v26.12.31
//!                  have in its place
//!   * `fragment` — TCP-only, random-sized chunks with delays
//!   * `noise`    — UDP-only, prepended random bytes per datagram
//!
//! **Symmetric configuration is mandatory.** The variants do a stateful
//! handshake — mismatch → the connection is dropped server-side. The
//! share-link's `fm=` parameter (added in xray-core v26.3.27) ships
//! the same settings to v2rayN / Hiddify / sing-box so subscriptions
//! bootstrap clients automatically; old client builds that don't
//! understand `fm=` will fail to connect — that's intentional.

import { useEffect, useMemo, useState, type Key } from 'react';
import {
  App,
  Alert,
  Button,
  Form,
  Input,
  InputNumber,
  Select,
  Switch,
  Tooltip,
  Typography,
} from 'antd';
import type { FormListFieldData } from 'antd';
import { DeleteOutlined, PlusOutlined, ReloadOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import {
  FINALMASK_LABEL_KEYS,
  useAllowedFinalMasks,
  type FinalMaskTransport,
} from '@/api/finalmaskSupport';
import type { XmcProfile } from '@/api/types';
import { uuid } from '@/lib/id';
import { InputField, RangePair, Section, SelectField, SideBySide, SwitchField } from '../widgets';
import type { FormValues, SudokuAscii } from '../form/types';

/** Sudoku padding is `uint32` on the proto but xray rejects values above
 *  255 — same range the upstream docs document. */
const SUDOKU_PADDING_MAX = 255;

/** The two spellings xray's conf parser takes a Tsudoku password in. */
const UUID_RE = /^([0-9a-f]{32}|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;

/** xray encrypts `verifyToken + password` under a 1024-bit RSA key with
 *  PKCS#1 v1.5 padding: 128 bytes of block, 11 of padding, 4 of token. */
const XMC_PASSWORD_MAX_BYTES = 113;

/** Operator-selectable ASCII modes for Sudoku. `''` (empty) means
 *  "use xray's default" and is the form's resting state. */
const ASCII_MODES: Exclude<SudokuAscii, ''>[] = ['prefer_entropy', 'prefer_ascii'];

const ASCII_OPTIONS = ASCII_MODES.map((value) => ({ value, label: value }));

/** The tab renders the matrix; it does not enforce it. Snapping an
 *  unsupported value back lives in the forms' guard hooks, which stay mounted
 *  — antd only mounts a tab pane on its first visit, so a rule living here
 *  would fire or not depending on which tabs the operator happened to open.
 *
 *  `transport` arrives already folded into the backend's vocabulary: the tab
 *  is shared with the outbound form, whose protocol spellings differ. */
export function FinalMaskTab({
  transport,
  security,
  side = 'inbound',
}: {
  transport: FinalMaskTransport;
  security: string;
  /** Which end the form configures. The masks read the same on both but for
   *  two: XICMP has a server-only allowlist an outbound has no use for, and a
   *  Tsudoku password is minted on the server and only copied on the client. */
  side?: 'inbound' | 'outbound';
}) {
  const { t } = useTranslation();
  const form = Form.useFormInstance<FormValues>();
  const kind = Form.useWatch('finalmask_kind', form);
  const { allowed, isPending } = useAllowedFinalMasks(transport, security);

  const variantOptions = useMemo(
    () => allowed.map((value) => ({ value, label: t(FINALMASK_LABEL_KEYS[value]) })),
    [allowed, t],
  );

  return (
    <>
      {/* WireGuard gets its own notice: the generic one talks about masks
          riding to the client in the share-link, and here they cannot. The
          client is a stock WireGuard app, its config has no field for a mask,
          and the one kind offered is offered precisely because the client
          never has to know about it. */}
      <Alert
        type="info"
        showIcon
        title={t(
          transport === 'wireguard' ? 'inbounds.finalmaskNoticeWg' : 'inbounds.finalmaskNotice',
        )}
        style={{ marginBottom: 16 }}
      />
      <Form.Item
        name="finalmask_kind"
        label={t('inbounds.finalmaskKind')}
        tooltip={t('inbounds.finalmaskKindTooltip')}
        extra={t('inbounds.finalmaskKindScopeHint')}
        style={{ marginBottom: 16 }}
      >
        <Select options={variantOptions} loading={isPending} disabled={isPending} />
      </Form.Item>

      {kind === 'sudoku' && <SudokuFields />}
      {kind === 'tsudoku' && <TsudokuFields side={side} />}
      {kind === 'fragment' && <FragmentFields />}
      {kind === 'noise' && <NoiseFields />}
      {kind === 'salamander' && <SalamanderFields />}
      {kind === 'xmc' && <XmcFields />}
      {kind === 'xicmp' && <XicmpFields side={side} />}
    </>
  );
}

/** A nickname was typed but the lookup never ran, so the row carries no UUID
 *  or signature and would be dropped on save. */
function unresolved(row: XmcProfile | undefined): boolean {
  return Boolean(row?.username?.trim()) && !row?.uuid;
}

/** XMC — the inbound pretends to be a vanilla Minecraft server: a real login
 *  in the clear, then AES-CFB8, then the tunnel sliced into `xmc:data`
 *  custom-payload packets. Probing the port answers like a genuine server.
 *
 *  The profiles are real Mojang session data. Nothing in the protocol checks
 *  them — but nothing stops an observer from checking either, and an invented
 *  profile is the anomaly the mask exists to avoid. So the form resolves them
 *  by nickname through the panel rather than asking anyone to paste a signed
 *  textures blob by hand. */
function XmcFields() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const form = Form.useFormInstance<FormValues>();
  // Keyed by the row's stable `key`, not its index: rows are added and removed
  // while a lookup is in flight, and one shared "which row is busy" number
  // would clear the wrong spinner.
  const [resolving, setResolving] = useState<ReadonlySet<Key>>(new Set());

  const rows = Form.useWatch('finalmask_xmc_profiles', form) as XmcProfile[] | undefined;

  const resolve = async (index: number, key: Key) => {
    const profiles = form.getFieldValue('finalmask_xmc_profiles') as XmcProfile[];
    const username = (profiles[index]?.username ?? '').trim();
    if (!username) {
      message.warning(t('inbounds.finalmaskXmcResolveNeedsName'));
      return;
    }
    setResolving((prev) => new Set(prev).add(key));
    try {
      const { data } = await apiClient.get<XmcProfile>('/mojang/profile', {
        params: { username },
      });
      // Re-read after the await and write one row, never the whole list: a
      // lookup running next to this one may already have filled another row,
      // and rewriting the array wholesale would undo it. If the row moved or
      // was retyped meanwhile, this answer is no longer about it.
      const current = form.getFieldValue('finalmask_xmc_profiles') as XmcProfile[];
      if ((current[index]?.username ?? '').trim() !== username) return;
      // Mojang's spelling wins — it may differ in case from what was typed,
      // and the profile has to match the account exactly.
      form.setFieldValue(['finalmask_xmc_profiles', index], { ...data });
      message.success(t('inbounds.finalmaskXmcResolved', { name: data.username }));
    } catch (e) {
      message.error(apiErrorMessage(e) ?? t('inbounds.finalmaskXmcResolveFailed'));
    } finally {
      setResolving((prev) => {
        const next = new Set(prev);
        next.delete(key);
        return next;
      });
    }
  };

  return (
    <Section itemKey="finalmask-xmc" labelKey="inbounds.finalmaskXmcSection">
      <Alert
        type="warning"
        showIcon
        title={t('inbounds.finalmaskXmcPrivacyNotice')}
        style={{ marginBottom: 16 }}
      />
      <SideBySide>
        <Form.Item
          name="finalmask_xmc_hostname"
          label={t('inbounds.finalmaskXmcHostname')}
          tooltip={t('inbounds.finalmaskXmcHostnameTooltip')}
        >
          <Input
            placeholder={t('inbounds.finalmaskXmcHostnamePlaceholder')}
            allowClear
          />
        </Form.Item>
        <Form.Item
          name="finalmask_xmc_password"
          label={t('inbounds.finalmaskXmcPassword')}
          tooltip={t('inbounds.finalmaskXmcPasswordTooltip')}
          rules={[
            {
              validator: (_, v: string) => {
                if (!v || !v.trim()) {
                  return Promise.reject(new Error(t('inbounds.finalmaskXmcPasswordRequired')));
                }
                // The handshake encrypts `verifyToken + password` under a
                // 1024-bit RSA key with PKCS#1 v1.5 padding, which leaves 113
                // bytes. Longer fails at connect time, not at save time, so
                // catch it here where it can still be explained.
                const bytes = new TextEncoder().encode(v).length;
                return bytes > XMC_PASSWORD_MAX_BYTES
                  ? Promise.reject(
                      new Error(
                        t('inbounds.finalmaskXmcPasswordTooLong', {
                          bytes,
                          max: XMC_PASSWORD_MAX_BYTES,
                        }),
                      ),
                    )
                  : Promise.resolve();
              },
            },
          ]}
        >
          <Input.Password
            placeholder={t('inbounds.finalmaskXmcPasswordPlaceholder')}
            allowClear
          />
        </Form.Item>
      </SideBySide>

      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 8 }}>
        {t('inbounds.finalmaskXmcProfilesHint')}
      </Typography.Paragraph>

      {/* A row is only a profile once all four fields are filled — the
          adapter drops half-filled ones on the way out, and without this the
          operator would type three nicknames, never press Resolve, and get a
          toast about having no profiles while three of them sit on screen. */}
      <Form.List
        name="finalmask_xmc_profiles"
        rules={[
          {
            validator: (_, rows: XmcProfile[] | undefined) =>
              (rows ?? []).some(
                (r) =>
                  r?.username?.trim() &&
                  r?.uuid &&
                  r?.textures_value &&
                  r?.textures_signature,
              )
                ? Promise.resolve()
                : Promise.reject(new Error(t('inbounds.finalmaskXmcProfilesRequired'))),
          },
        ]}
      >
        {(fields, { add, remove }, { errors }) => (
          <>
            {fields.map((field: FormListFieldData) => (
              <div
                key={field.key}
                style={{
                  display: 'flex',
                  gap: 8,
                  alignItems: 'flex-start',
                  marginBottom: 8,
                }}
              >
                <Form.Item
                  name={[field.name, 'username']}
                  style={{ marginBottom: 0, flex: '0 0 200px' }}
                  // A typed-but-unresolved row looks finished and is not.
                  validateStatus={unresolved(rows?.[field.name]) ? 'warning' : undefined}
                  help={
                    unresolved(rows?.[field.name])
                      ? t('inbounds.finalmaskXmcProfileUnresolved')
                      : undefined
                  }
                >
                  <Input
                    placeholder={t('inbounds.finalmaskXmcUsernamePlaceholder')}
                    onPressEnter={(e) => {
                      e.preventDefault();
                      void resolve(field.name, field.key);
                    }}
                  />
                </Form.Item>
                <Button
                  onClick={() => void resolve(field.name, field.key)}
                  loading={resolving.has(field.key)}
                  disabled={resolving.has(field.key)}
                >
                  {t('inbounds.finalmaskXmcResolve')}
                </Button>
                {/* Resolved, not typed: shown so it is obvious the row is
                    filled and which account it points at, but read-only —
                    hand-editing a UUID or a signature only breaks the
                    signature's agreement with the name. */}
                <Form.Item name={[field.name, 'uuid']} style={{ marginBottom: 0, flex: 1 }}>
                  <Input readOnly placeholder={t('inbounds.finalmaskXmcUuidPlaceholder')} />
                </Form.Item>
                <Form.Item name={[field.name, 'textures_value']} hidden>
                  <Input />
                </Form.Item>
                <Form.Item name={[field.name, 'textures_signature']} hidden>
                  <Input />
                </Form.Item>
                <Button
                  type="text"
                  danger
                  icon={<DeleteOutlined />}
                  disabled={fields.length === 1}
                  onClick={() => remove(field.name)}
                />
              </div>
            ))}
            <Button
              type="dashed"
              icon={<PlusOutlined />}
              onClick={() =>
                add({ username: '', uuid: '', textures_value: '', textures_signature: '' })
              }
              block
            >
              {t('inbounds.finalmaskXmcAddProfile')}
            </Button>
            <Form.ErrorList errors={errors} />
          </>
        )}
      </Form.List>
    </Section>
  );
}

/** Salamander — Hysteria 2's native obfs. Just a shared password; the
 *  hysteria2 share-link emits it as the standard `obfs=salamander&
 *  obfs-password=…` so any hysteria2 client (not only xray) picks it up. */
function SalamanderFields() {
  const { t } = useTranslation();
  return (
    <Section itemKey="finalmask-salamander" labelKey="inbounds.finalmaskSalamanderSection">
      <Form.Item
        name="finalmask_salamander_password"
        label={t('inbounds.finalmaskSalamanderPassword')}
        tooltip={t('inbounds.finalmaskSalamanderPasswordTooltip')}
        rules={[
          {
            validator: (_, v: string) =>
              v && v.trim()
                ? Promise.resolve()
                : Promise.reject(new Error(t('inbounds.finalmaskSalamanderPasswordRequired'))),
          },
        ]}
        style={{ marginBottom: 0 }}
      >
        <Input.Password
          placeholder={t('inbounds.finalmaskSalamanderPasswordPlaceholder')}
          allowClear
        />
      </Form.Item>
    </Section>
  );
}

/** XICMP — the UDP transport carried inside ICMP Echo, so on the wire it is
 *  ping traffic. xray reads one `IPs` field on both ends and means opposite
 *  things by it, hence two lists: on an inbound the first says who may connect
 *  and the second is what clients are told to ping. An outbound is a client,
 *  so only the second applies to it. */
function XicmpFields({ side }: { side: 'inbound' | 'outbound' }) {
  const { t } = useTranslation();
  const addresses = () => (
    <Select
      mode="tags"
      open={false}
      tokenSeparators={[',', ' ']}
      placeholder="203.0.113.9"
      style={{ fontFamily: 'var(--font-mono)' }}
    />
  );
  return (
    <Section itemKey="finalmask-xicmp" labelKey="inbounds.finalmaskXicmpSection">
      <Alert
        type="warning"
        showIcon
        title={t('inbounds.finalmaskXicmpNotice')}
        style={{ marginBottom: 16 }}
      />
      {side === 'inbound' && (
        <Form.Item
          name="finalmask_xicmp_allowed_client_ips"
          label={t('inbounds.finalmaskXicmpAllowedClientIps')}
          tooltip={t('inbounds.finalmaskXicmpAllowedClientIpsTooltip')}
        >
          {addresses()}
        </Form.Item>
      )}
      <Form.Item
        name="finalmask_xicmp_server_ips"
        label={t('inbounds.finalmaskXicmpServerIps')}
        tooltip={t(
          side === 'inbound'
            ? 'inbounds.finalmaskXicmpServerIpsTooltip'
            : 'inbounds.finalmaskXicmpServerIpsTooltipOutbound',
        )}
      >
        {addresses()}
      </Form.Item>
      <Form.Item
        name="finalmask_xicmp_dgram"
        label={t('inbounds.finalmaskXicmpDgram')}
        tooltip={t('inbounds.finalmaskXicmpDgramTooltip')}
        valuePropName="checked"
        style={{ marginBottom: 0 }}
      >
        <Switch />
      </Form.Item>
    </Section>
  );
}

function SudokuFields() {
  const { t } = useTranslation();
  return (
    <Section itemKey="finalmask-sudoku" labelKey="inbounds.finalmaskSudokuSection">
      <Form.Item
        name="finalmask_sudoku_password"
        label={t('inbounds.finalmaskSudokuPassword')}
        tooltip={t('inbounds.finalmaskSudokuPasswordTooltip')}
        rules={[
          {
            validator: (_, v: string) =>
              v && v.trim()
                ? Promise.resolve()
                : Promise.reject(new Error(t('inbounds.finalmaskSudokuPasswordRequired'))),
          },
        ]}
      >
        <Input.Password
          placeholder={t('inbounds.finalmaskSudokuPasswordPlaceholder')}
          allowClear
        />
      </Form.Item>
      <Form.Item
        name="finalmask_sudoku_ascii"
        label={t('inbounds.finalmaskSudokuAscii')}
        tooltip={t('inbounds.finalmaskSudokuAsciiTooltip')}
      >
        <Select options={ASCII_OPTIONS} />
      </Form.Item>
      {/* The byte layout itself. A list rather than the single `customTable`,
          because the core folds the singular into the plural and then cycles
          through the set once per encoded byte — one entry behaves exactly
          like the old scalar did. Ignored outright in prefer_ascii mode, which
          the hint says, since the core silently drops them there. */}
      <Form.Item
        name="finalmask_sudoku_custom_tables"
        label={t('inbounds.finalmaskSudokuTables')}
        tooltip={t('inbounds.finalmaskSudokuTablesTooltip')}
        rules={[
          {
            validator: (_, rows: string[] | undefined) => {
              const bad = (rows ?? [])
                .map((r) => r.trim().toLowerCase().replace(/\s+/g, ''))
                .filter((r) => r !== '')
                .find(
                  (r) =>
                    r.length !== 8 ||
                    /[^xpv]/.test(r) ||
                    (r.match(/x/g) ?? []).length !== 2 ||
                    (r.match(/p/g) ?? []).length !== 2 ||
                    (r.match(/v/g) ?? []).length !== 4,
                );
              return bad === undefined
                ? Promise.resolve()
                : Promise.reject(new Error(t('inbounds.finalmaskSudokuTablesInvalid', { table: bad })));
            },
          },
        ]}
      >
        <Select
          mode="tags"
          open={false}
          tokenSeparators={[',', ' ']}
          placeholder="xpvvvvpx"
          style={{ fontFamily: 'var(--font-mono)' }}
        />
      </Form.Item>

      <SideBySide>
        <Form.Item
          name="finalmask_sudoku_padding_min"
          label={t('inbounds.finalmaskSudokuPaddingMin')}
          tooltip={t('inbounds.finalmaskSudokuPaddingTooltip')}
          style={{ flex: 1, marginBottom: 0 }}
        >
          <InputNumber min={0} max={SUDOKU_PADDING_MAX} />
        </Form.Item>
        <Form.Item
          name="finalmask_sudoku_padding_max"
          label={t('inbounds.finalmaskSudokuPaddingMax')}
          style={{ flex: 1, marginBottom: 0 }}
        >
          <InputNumber min={0} max={SUDOKU_PADDING_MAX} />
        </Form.Item>
      </SideBySide>
    </Section>
  );
}

function TsudokuFields({ side }: { side: 'inbound' | 'outbound' }) {
  const { t } = useTranslation();
  const form = Form.useFormInstance<FormValues>();
  const mint = side === 'inbound';
  // The password has to be a UUID, so an empty field is nothing anyone would
  // fill in by hand. An outbound repeats the server's and must not invent one.
  useEffect(() => {
    if (mint && !form.getFieldValue('finalmask_tsudoku_password')) {
      form.setFieldValue('finalmask_tsudoku_password', uuid());
    }
  }, [mint, form]);

  return (
    <Section itemKey="finalmask-tsudoku" labelKey="inbounds.finalmaskTsudokuSection">
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 12 }}>
        {t('inbounds.finalmaskTsudokuHint')}
      </Typography.Paragraph>
      <Form.Item
        name="finalmask_tsudoku_password"
        label={t('inbounds.finalmaskTsudokuPassword')}
        tooltip={t('inbounds.finalmaskTsudokuPasswordTooltip')}
        rules={[
          {
            validator: (_, v: string | undefined) =>
              UUID_RE.test((v ?? '').trim())
                ? Promise.resolve()
                : Promise.reject(new Error(t('inbounds.finalmaskTsudokuPasswordInvalid'))),
          },
        ]}
        style={{ marginBottom: 12 }}
      >
        <Input
          style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
          placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
          autoComplete="off"
          spellCheck={false}
          suffix={
            mint ? (
              <Tooltip title={t('inbounds.finalmaskTsudokuRegenerate')}>
                <Button
                  size="small"
                  type="text"
                  icon={<ReloadOutlined />}
                  aria-label={t('inbounds.finalmaskTsudokuRegenerate')}
                  onClick={() => {
                    form.setFieldValue('finalmask_tsudoku_password', uuid());
                    void form.validateFields(['finalmask_tsudoku_password']);
                  }}
                  style={{ marginInlineEnd: -4 }}
                />
              </Tooltip>
            ) : undefined
          }
        />
      </Form.Item>
      <Form.Item
        name="finalmask_tsudoku_padding_rate"
        label={t('inbounds.finalmaskTsudokuPaddingRate')}
        tooltip={t('inbounds.finalmaskTsudokuPaddingRateTooltip')}
        style={{ marginBottom: 12 }}
      >
        <InputNumber min={0} max={1} step={0.05} placeholder="0" />
      </Form.Item>
      <SwitchField
        name="finalmask_tsudoku_low_entropy"
        labelKey="inbounds.finalmaskTsudokuLowEntropy"
        tooltipKey="inbounds.finalmaskTsudokuLowEntropyTooltip"
        last
      />
    </Section>
  );
}

function FragmentFields() {
  const { t } = useTranslation();
  const form = Form.useFormInstance<FormValues>();
  // The explicit "from..to" segment inputs only matter for the `range` mode;
  // tlshello / all encode their packets pair internally (0,1 / 0,0), so we
  // hide the raw inputs to keep the operator out of the magic-numbers trap.
  const packetsMode = Form.useWatch('finalmask_fragment_packets_mode', form);
  // Reject malformed range-list input ("3-5-7", "40-", "200-100") so a typo
  // surfaces inline instead of silently truncating or sending an inverted range.
  const rangeListRule = {
    validator(_rule: unknown, value: unknown) {
      const text = typeof value === 'string' ? value.trim() : '';
      if (!text) return Promise.resolve();
      for (const raw of text.split(',')) {
        const part = raw.trim();
        if (!part) continue;
        const seg = part.split('-').map((s) => s.trim());
        if (seg.length > 2 || seg.some((s) => !/^\d+$/.test(s))) {
          return Promise.reject(new Error(t('inbounds.finalmaskFragmentRangeInvalid')));
        }
        if (seg.length === 2 && Number(seg[0]) > Number(seg[1])) {
          return Promise.reject(new Error(t('inbounds.finalmaskFragmentRangeOrder')));
        }
      }
      return Promise.resolve();
    },
  };
  return (
    <Section itemKey="finalmask-fragment" labelKey="inbounds.finalmaskFragmentSection">
      <Typography.Paragraph
        type="secondary"
        style={{ fontSize: 12, marginBottom: 12 }}
      >
        {t('inbounds.finalmaskFragmentHint')}
      </Typography.Paragraph>
      <SelectField
        name="finalmask_fragment_packets_mode"
        labelKey="inbounds.finalmaskFragmentPacketsMode"
        tooltipKey="inbounds.finalmaskFragmentPacketsModeTooltip"
        options={[
          { value: 'tlshello', label: t('inbounds.finalmaskFragmentModeTlshello') },
          { value: 'all', label: t('inbounds.finalmaskFragmentModeAll') },
          { value: 'range', label: t('inbounds.finalmaskFragmentModeRange') },
        ]}
      />
      {packetsMode === 'range' && (
        <RangePair
          labelKey="inbounds.finalmaskFragmentPackets"
          tooltipKey="inbounds.finalmaskFragmentPacketsTooltip"
          minName="finalmask_fragment_packets_from"
          maxName="finalmask_fragment_packets_to"
          // Empty ends are not "the default" here: they are sent as 0/0, which
          // is whole-stream segmentation, and 0/1 is the ClientHello shortcut
          // — either way the inbound reopens in another mode than the one
          // picked. xray also rejects a range that starts at 0.
          required={{ floor: 1, messageKey: 'inbounds.finalmaskFragmentPacketsRange' }}
        />
      )}
      <InputField
        name="finalmask_fragment_lengths"
        labelKey="inbounds.finalmaskFragmentLengths"
        tooltipKey="inbounds.finalmaskFragmentLengthsTooltip"
        rules={[rangeListRule]}
      />
      <InputField
        name="finalmask_fragment_delays"
        labelKey="inbounds.finalmaskFragmentDelays"
        tooltipKey="inbounds.finalmaskFragmentDelaysTooltip"
        rules={[rangeListRule]}
        last
      />
    </Section>
  );
}

/** One noise item. Extracted into its own component so it can `useWatch` its
 *  own `packet_hex`: per xray a noise item is EITHER a literal hex prefix OR a
 *  random-length range, never both. When a literal is set the range is dropped
 *  on save ("packet wins"), so we disable the random inputs — otherwise the
 *  operator fills both and the random bytes vanish silently. */
function NoiseItemRow({
  field,
  idx,
  disableRemove,
  onRemove,
  hexRule,
}: {
  field: FormListFieldData;
  idx: number;
  disableRemove: boolean;
  onRemove: () => void;
  hexRule: object;
}) {
  const { t } = useTranslation();
  const form = Form.useFormInstance<FormValues>();
  const packetHex = Form.useWatch(
    ['finalmask_noise_items', field.name, 'packet_hex'],
    form,
  );
  const hasLiteral = (packetHex ?? '').trim() !== '';
  return (
    <div
      style={{
        border: '1px solid var(--border)',
        borderRadius: 8,
        padding: 12,
        marginBottom: 8,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          marginBottom: 8,
        }}
      >
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {t('inbounds.finalmaskNoiseItem', { n: idx + 1 })}
        </Typography.Text>
        <Button
          type="text"
          danger
          size="small"
          icon={<DeleteOutlined />}
          // Keep at least one row so the list never renders empty;
          // a single blank item is treated as "no noise" server-side.
          disabled={disableRemove}
          aria-label={t('inbounds.finalmaskNoiseRemoveItem')}
          onClick={onRemove}
        />
      </div>
      <Form.Item
        name={[field.name, 'packet_hex']}
        label={t('inbounds.finalmaskNoisePacketHex')}
        tooltip={t('inbounds.finalmaskNoisePacketHexTooltip')}
        rules={[hexRule]}
      >
        <Input placeholder="e.g. deadbeef or empty" allowClear />
      </Form.Item>
      <Form.Item
        label={t('inbounds.finalmaskNoiseRand')}
        tooltip={t('inbounds.finalmaskNoiseRandTooltip')}
      >
        <SideBySide>
          <Form.Item name={[field.name, 'rand_min']} noStyle>
            <InputNumber
              min={0}
              disabled={hasLiteral}
              placeholder="min"
            />
          </Form.Item>
          <Form.Item name={[field.name, 'rand_max']} noStyle>
            <InputNumber
              min={0}
              disabled={hasLiteral}
              placeholder="max"
            />
          </Form.Item>
        </SideBySide>
      </Form.Item>
      <Form.Item
        label={t('inbounds.finalmaskNoiseDelay')}
        tooltip={t('inbounds.finalmaskNoiseDelayTooltip')}
        style={{ marginBottom: 0 }}
      >
        <SideBySide>
          <Form.Item name={[field.name, 'delay_min']} noStyle>
            <InputNumber min={0} placeholder="min" />
          </Form.Item>
          <Form.Item name={[field.name, 'delay_max']} noStyle>
            <InputNumber min={0} placeholder="max" />
          </Form.Item>
        </SideBySide>
      </Form.Item>
    </div>
  );
}

function NoiseFields() {
  const { t } = useTranslation();
  // Backend's `decode_hex_relaxed` returns an empty Vec on the first non-hex
  // character, silently disabling that item. Catch typos at submit time so the
  // operator sees an error instead of a mysteriously broken inbound.
  const hexRule = {
    pattern: /^(?:0[xX])?[0-9a-fA-F\s:,]*$/,
    message: t('inbounds.finalmaskNoisePacketHexInvalid'),
  };
  return (
    <Section itemKey="finalmask-noise" labelKey="inbounds.finalmaskNoiseSection">
      <Typography.Paragraph
        type="secondary"
        style={{ fontSize: 12, marginBottom: 12 }}
      >
        {t('inbounds.finalmaskNoiseHint')}
      </Typography.Paragraph>
      <Form.List name="finalmask_noise_items">
        {(fields, { add, remove }) => (
          <>
            {fields.map((field, idx) => (
              <NoiseItemRow
                key={field.key}
                field={field}
                idx={idx}
                disableRemove={fields.length <= 1}
                onRemove={() => remove(field.name)}
                hexRule={hexRule}
              />
            ))}
            <Button
              type="dashed"
              size="small"
              icon={<PlusOutlined />}
              block
              onClick={() =>
                add({
                  packet_hex: '',
                  rand_min: null,
                  rand_max: null,
                  delay_min: null,
                  delay_max: null,
                })
              }
            >
              {t('inbounds.finalmaskNoiseAddItem')}
            </Button>
          </>
        )}
      </Form.List>
    </Section>
  );
}

