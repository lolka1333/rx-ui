//! Create/edit form for a custom outbound. Single vertical form (no tabs —
//! the shape is small): a VLESS or Hysteria 2 endpoint + transport + client-side
//! security, with Mux and Advanced (sendThrough / chaining) tucked into
//! collapsible sections. The protocol picker swaps the protocol-specific block
//! (VLESS UUID/flow/encryption vs. the Hysteria 2 password); transport/security
//! sub-fields appear inline the moment their kind is picked, since several carry
//! required values (Reality publicKey…).

import {
  App,
  Button,
  Form,
  Input,
  InputNumber,
  Select,
  Space,
  Switch,
  Typography,
} from 'antd';
import { memo, useCallback, useLayoutEffect, useMemo, useState } from 'react';
import { ImportOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import type { CustomOutbound, VlessEncryptionMode } from '@/api/types';
import { useFinalMaskGuard } from '@/api/finalmaskSupport';
import { PortHoppingFields } from '@/components/PortHoppingFields';
import { bbrProfileSelectOptions, MIN_RECEIVE_WINDOW, receiveWindowRule } from '@/lib/quic';
import { FinalMaskTab } from '@/pages/Inbounds/tabs/FinalMaskTab';
import { LinkParseError, parseOutboundLink } from './parseLink';
// Single source of truth for uTLS fingerprints — same list the inbound
// Reality/TLS tabs use (chrome … 360/qq … hello*_NNN version-pinned).
import { FINGERPRINT_OPTIONS, fingerprintRule } from '@/pages/Inbounds/helpers';
import {
  AddonLabel,
  HeaderListField,
  InputField,
  Section,
  SelectField,
  SideBySide,
  SubHeader,
  SwitchField,
} from '@/pages/Inbounds/widgets';
import {
  MASQUE_DEFAULT_SNI,
  OUTBOUND_DEFAULTS,
  outboundToForm,
  type OutboundFormValues,
  type OutboundNetwork,
  type OutboundProtocol,
  type OutboundSecurity,
} from './form';

interface OutboundFormProps {
  formKey: number;
  form: ReturnType<typeof Form.useForm<OutboundFormValues>>[0];
  editing: CustomOutbound | null;
  onFinish: (values: OutboundFormValues) => void;
}

const PROTOCOL_OPTIONS = [
  { value: 'vless', label: 'VLESS' },
  { value: 'hysteria', label: 'Hysteria2' },
  { value: 'wireguard', label: 'WireGuard' },
  { value: 'masque', label: 'MASQUE' },
];

const NETWORK_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'ws', label: 'WebSocket' },
  { value: 'xhttp', label: 'XHTTP' },
];

const SECURITY_OPTIONS = [
  { value: 'none', label: 'None' },
  { value: 'tls', label: 'TLS' },
  { value: 'reality', label: 'Reality' },
];

// Hysteria 2 rides on QUIC, which is always TLS — the only valid security.
const HYSTERIA_SECURITY_OPTIONS = [{ value: 'tls', label: 'TLS' }];

const XHTTP_MODE_OPTIONS = [
  { value: 'auto', label: 'auto' },
  { value: 'packet-up', label: 'packet-up' },
  { value: 'stream-up', label: 'stream-up' },
  { value: 'stream-one', label: 'stream-one' },
];

const ALPN_OPTIONS = [
  { value: 'h2', label: 'h2' },
  { value: 'http/1.1', label: 'http/1.1' },
  { value: 'h3', label: 'h3' },
];

// Small inline heading for a conditional block, with a hairline divider above
// so transport / security groups read as distinct without nesting a Collapse.
export const OutboundForm = memo(function OutboundForm({
  formKey,
  form,
  editing,
  onFinish,
}: OutboundFormProps) {
  const { t } = useTranslation();
  const protocol = Form.useWatch('protocol_kind', form) as OutboundProtocol | undefined;
  const isHysteria = protocol === 'hysteria';
  // The receive windows' floor, shown in the empty fields and flagged under
  // it while a smaller value is typed (same as the inbound's QUIC tab).
  const windowPlaceholder = t('inbounds.quicWindowPlaceholder', { min: MIN_RECEIVE_WINDOW });
  const windowRules = useMemo(
    () => [receiveWindowRule(t('inbounds.quicWindowMin', { min: MIN_RECEIVE_WINDOW }))],
    [t],
  );
  const isWireguard = protocol === 'wireguard';
  const isMasque = protocol === 'masque';
  const isWarpTunnel = editing?.protocol.kind === 'wireguard' && editing.protocol.warp;
  const network = Form.useWatch('network', form) as OutboundNetwork | undefined;
  const security = Form.useWatch('security', form) as OutboundSecurity | undefined;
  const tlsCa = Form.useWatch('tls_ca_certificates', form) as string | undefined;
  const hasTlsCa = !!tlsCa?.trim();
  const encryptionMode = Form.useWatch('encryption_mode', form) as
    | VlessEncryptionMode
    | undefined;
  const xhttpObfs = Form.useWatch('xhttp_x_padding_obfs_mode', form) as boolean | undefined;
  const hyCongestion = Form.useWatch('hy_congestion', form) as string | undefined;
  const { message } = App.useApp();
  const [linkText, setLinkText] = useState('');

  // Drop a mask this transport cannot run — the outbound half of the rule the
  // inbound form applies in `useProtocolGuards`.
  useFinalMaskGuard(
    isHysteria ? 'hysteria' : (network ?? 'tcp'),
    security ?? 'none',
    () => form.getFieldValue('finalmask_kind'),
    () => form.setFieldValue('finalmask_kind', 'none'),
  );

  // Paste a vless:// or hysteria2:// share-link → overlay its fields on a clean
  // default base. Keep the operator's tag (use the link's #name only when the
  // tag is empty) and the enabled flag.
  const applyLink = useCallback(() => {
    const text = linkText.trim();
    if (!text) return;
    try {
      const parsed = parseOutboundLink(text);
      const cur = form.getFieldsValue(true) as OutboundFormValues;
      form.setFieldsValue({
        ...OUTBOUND_DEFAULTS,
        ...parsed,
        tag: cur.tag?.trim() ? cur.tag : (parsed.tag ?? ''),
        enabled: cur.enabled ?? true,
      });
      setLinkText('');
      message.success(t('outbounds.linkParsed'));
    } catch (e) {
      message.error(
        e instanceof LinkParseError ? t(e.i18nKey, e.params ?? {}) : t('outbounds.linkError'),
      );
    }
  }, [linkText, form, message, t]);

  useLayoutEffect(() => {
    form.resetFields();
  }, [formKey, form]);

  const initialValues = useMemo(
    () => (editing != null ? outboundToForm(editing) : OUTBOUND_DEFAULTS),
    [editing],
  );

  // WireGuard is its own shape: the tunnel dials UDP itself, so the stream
  // layer, its security, the masks and mux are never consulted — offering them
  // would be four sections of settings that do nothing. What it does need is a
  // keypair, a peer and the addresses the tunnel hands out.
  if (isWireguard) {
    return (
      <Form
        className="app-form-rows"
        key={formKey}
        form={form}
        layout="vertical"
        initialValues={initialValues}
        onFinish={onFinish}
        style={{ marginTop: 8 }}
      >
        <InputField
          name="tag"
          labelKey="outbounds.tag"
          tooltipKey="outbounds.tagHint"
          rules={[{ required: true, message: t('outbounds.tagRequired') }]}
        />

        <Form.Item name="protocol_kind" label={t('outbounds.protocol')}>
          <Select options={PROTOCOL_OPTIONS} />
        </Form.Item>

        {/* A registered tunnel says so: its keys came from Cloudflare, and
            retyping them by hand is how one stops working. */}
        {isWarpTunnel && (
          <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
            {t('outbounds.wgWarpNote')}
          </Typography.Text>
        )}

        <SubHeader>{t('outbounds.wgPeerSection')}</SubHeader>

        <InputField
          name="wg_endpoint"
          labelKey="outbounds.wgEndpoint"
          tooltipKey="outbounds.wgEndpointHint"
          rules={[{ required: true, message: t('outbounds.wgEndpointRequired') }]}
        />
        <InputField
          name="wg_peer_public_key"
          labelKey="outbounds.wgPeerKey"
          tooltipKey="outbounds.wgPeerKeyHint"
          rules={[{ required: true, message: t('outbounds.wgPeerKeyRequired') }]}
        />
        {/* Optional on most peers, mandatory on the ones that use it: without a
            matching value the handshake with such a peer never completes. */}
        <InputField
          name="wg_pre_shared_key"
          labelKey="outbounds.wgPreSharedKey"
          tooltipKey="outbounds.wgPreSharedKeyHint"
        />

        <SubHeader>{t('outbounds.wgLocalSection')}</SubHeader>

        <InputField
          name="wg_secret_key"
          labelKey="outbounds.wgSecretKey"
          tooltipKey="outbounds.wgSecretKeyHint"
          rules={[{ required: true, message: t('outbounds.wgSecretKeyRequired') }]}
        />
        <Form.Item
          name="wg_address"
          label={t('outbounds.wgAddress')}
          tooltip={t('outbounds.wgAddressHint')}
          rules={[{ required: true, message: t('outbounds.wgAddressRequired') }]}
          style={{ marginBottom: 12 }}
        >
          {/* Free entry: these come from the peer's own config, one per family. */}
          <Select mode="tags" open={false} tokenSeparators={[',', ' ']} placeholder="10.2.0.2/32" />
        </Form.Item>

        <SideBySide>
          <Form.Item
            name="wg_mtu"
            label={t('outbounds.wgMtu')}
            tooltip={t('outbounds.wgMtuHint')}
            style={{ flex: 1, marginBottom: 12 }}
          >
            <InputNumber min={0} max={1500} placeholder="1420" style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            name="wg_keep_alive"
            label={t('outbounds.wgKeepAlive')}
            tooltip={t('outbounds.wgKeepAliveHint')}
            style={{ flex: 1, marginBottom: 12 }}
          >
            <InputNumber min={0} max={65535} placeholder="0" style={{ width: '100%' }} />
          </Form.Item>
          <Form.Item
            name="wg_reserved"
            label={t('outbounds.wgReserved')}
            tooltip={t('outbounds.wgReservedHint')}
            style={{ flex: 1, marginBottom: 12 }}
          >
            <Input placeholder="—" spellCheck={false} />
          </Form.Item>
        </SideBySide>

        {/* Only bites when the peer is named by domain: the core's default
            picks at random among every A and AAAA it gets back, which on a
            half-broken v6 path is a tunnel that works every other time. */}
        <Form.Item
          name="wg_domain_strategy"
          label={t('outbounds.wgDomainStrategy')}
          tooltip={t('outbounds.wgDomainStrategyHint')}
        >
          <Select
            options={[
              { value: '', label: t('outbounds.wgDomainStrategyDefault') },
              { value: 'ForceIPv4', label: 'ForceIPv4' },
              { value: 'ForceIPv6', label: 'ForceIPv6' },
              { value: 'ForceIPv4v6', label: 'ForceIPv4v6' },
              { value: 'ForceIPv6v4', label: 'ForceIPv6v4' },
            ]}
          />
        </Form.Item>

        {/* Resolvers reached through the tunnel. Without them the core
            resolves the tunnel's names the way it resolves everything else,
            which is what sends the lookups around the tunnel instead of
            through it. */}
        <Form.Item
          name="wg_remote_dns"
          label={t('outbounds.wgRemoteDns')}
          tooltip={t('outbounds.wgRemoteDnsHint')}
        >
          <Select
            mode="tags"
            tokenSeparators={[',', ' ']}
            placeholder={t('outbounds.wgRemoteDnsPlaceholder')}
            open={false}
          />
        </Form.Item>

        <SwitchField name="enabled" labelKey="outbounds.enabled" last />
      </Form>
    );
  }

  // WARP over MASQUE builds its own transport and TLS, so — as for WireGuard —
  // only the tunnel's own fields are offered: the edge, its key, ours, and the
  // addresses the registration handed out.
  if (isMasque) {
    return (
      <Form
        className="app-form-rows"
        key={formKey}
        form={form}
        layout="vertical"
        initialValues={initialValues}
        onFinish={onFinish}
        style={{ marginTop: 8 }}
      >
        <InputField
          name="tag"
          labelKey="outbounds.tag"
          tooltipKey="outbounds.tagHint"
          rules={[{ required: true, message: t('outbounds.tagRequired') }]}
        />

        <Form.Item name="protocol_kind" label={t('outbounds.protocol')}>
          <Select options={PROTOCOL_OPTIONS} />
        </Form.Item>

        {editing?.protocol.kind === 'masque' && (
          <Typography.Text type="secondary" style={{ display: 'block', marginBottom: 12 }}>
            {t('outbounds.msWarpNote')}
          </Typography.Text>
        )}

        <SubHeader>{t('outbounds.msEdgeSection')}</SubHeader>

        <SideBySide>
          <Form.Item
            name="ms_endpoint"
            label={t('outbounds.msEndpoint')}
            tooltip={t('outbounds.msEndpointHint')}
            rules={[{ required: true, message: t('outbounds.msEndpointRequired') }]}
            style={{ flex: 2, marginBottom: 12 }}
          >
            <Input placeholder="162.159.198.2:443" spellCheck={false} />
          </Form.Item>
          <Form.Item
            name="ms_http2"
            label="HTTP/2"
            tooltip={t('outbounds.msHttp2Hint')}
            valuePropName="checked"
            style={{ flex: 1, marginBottom: 12 }}
          >
            <Switch size="small" />
          </Form.Item>
        </SideBySide>
        <Form.Item
          name="ms_server_name"
          label={t('outbounds.tlsServerName')}
          tooltip={t('outbounds.msServerNameHint')}
        >
          <Input placeholder={MASQUE_DEFAULT_SNI} spellCheck={false} allowClear />
        </Form.Item>
        <InputField
          name="ms_peer_public_key"
          labelKey="outbounds.wgPeerKey"
          tooltipKey="outbounds.msPeerKeyHint"
          rules={[{ required: true, message: t('outbounds.wgPeerKeyRequired') }]}
        />

        <SubHeader>{t('outbounds.wgLocalSection')}</SubHeader>

        <InputField
          name="ms_private_key"
          labelKey="outbounds.wgSecretKey"
          tooltipKey="outbounds.msSecretKeyHint"
          rules={[{ required: true, message: t('outbounds.wgSecretKeyRequired') }]}
        />
        <Form.Item
          name="ms_address"
          label={t('outbounds.wgAddress')}
          tooltip={t('outbounds.msAddressHint')}
          rules={[{ required: true, message: t('outbounds.wgAddressRequired') }]}
          style={{ marginBottom: 12 }}
        >
          <Select mode="tags" open={false} tokenSeparators={[',', ' ']} placeholder="172.16.0.2/32" />
        </Form.Item>
        <Form.Item
          name="ms_remote_dns"
          label={t('outbounds.wgRemoteDns')}
          tooltip={t('outbounds.wgRemoteDnsHint')}
        >
          <Select
            mode="tags"
            tokenSeparators={[',', ' ']}
            placeholder={t('outbounds.wgRemoteDnsPlaceholder')}
            open={false}
          />
        </Form.Item>

        <SwitchField name="enabled" labelKey="outbounds.enabled" last />
      </Form>
    );
  }

  return (
    <Form
      className="app-form-rows"
      key={formKey}
      form={form}
      layout="vertical"
      initialValues={initialValues}
      onFinish={onFinish}
      style={{ marginTop: 8 }}
    >
      {/* Paste a vless:// or hysteria2:// link to auto-fill the whole form. */}
      <Space.Compact style={{ display: 'flex', marginBottom: 16 }}>
        <AddonLabel side="before">{t('outbounds.link')}</AddonLabel>
        <Input
          value={linkText}
          onChange={(e) => setLinkText(e.target.value)}
          onPressEnter={applyLink}
          placeholder={t('outbounds.linkPlaceholder')}
          allowClear
          style={{ flex: 1, minWidth: 0 }}
        />
        <Button type="primary" ghost icon={<ImportOutlined />} onClick={applyLink}>
          {t('outbounds.linkParse')}
        </Button>
      </Space.Compact>

      <InputField
        name="tag"
        labelKey="outbounds.tag"
        tooltipKey="outbounds.tagHint"
        rules={[{ required: true, message: t('outbounds.tagRequired') }]}
      />

      <Form.Item name="protocol_kind" label={t('outbounds.protocol')}>
        <Select
          options={PROTOCOL_OPTIONS}
          onChange={(val) => {
            // QUIC mandates TLS — snap security to it the moment hysteria is picked.
            if (val === 'hysteria') form.setFieldsValue({ security: 'tls' });
          }}
        />
      </Form.Item>

      {/* Endpoint — remote server address/port (shared by both protocols) */}
      <SideBySide>
        <Form.Item
          name="address"
          label={t('outbounds.address')}
          rules={[{ required: true, message: t('outbounds.addressRequired') }]}
          style={{ flex: 2, marginBottom: 12 }}
        >
          <Input placeholder="example.com" />
        </Form.Item>
        <Form.Item
          name="port"
          label={t('outbounds.port')}
          rules={[{ required: true, message: t('outbounds.portRequired') }]}
          style={{ flex: 1 }}
        >
          <InputNumber min={1} max={65535} />
        </Form.Item>
      </SideBySide>

      {!isHysteria && (
        <>
          <InputField
            name="uuid"
            labelKey="outbounds.uuid"
            rules={[{ required: true, message: t('outbounds.uuidRequired') }]}
          />

          <SideBySide>
            <Form.Item name="flow" label={t('outbounds.flow')} style={{ flex: 1 }}>
              <Select
                options={[
                  { value: '', label: t('outbounds.flowNone') },
                  { value: 'xtls-rprx-vision', label: 'xtls-rprx-vision' },
                ]}
              />
            </Form.Item>
            <Form.Item
              name="encryption_mode"
              label={t('outbounds.encryption')}
              tooltip={t('outbounds.encryptionHint')}
              style={{ flex: 1 }}
            >
              <Select
                options={[
                  { value: 'none', label: 'none' },
                  { value: 'mlkem768x25519plus', label: 'mlkem768x25519plus' },
                ]}
              />
            </Form.Item>
          </SideBySide>

          <Form.Item
            name="reverse_tag"
            label={t('outbounds.reverseTag')}
            tooltip={t('outbounds.reverseTagHint')}
          >
            <Input placeholder={t('outbounds.reverseTagPlaceholder')} allowClear />
          </Form.Item>

          {encryptionMode === 'mlkem768x25519plus' && (
            <>
              <SubHeader>{t('outbounds.encSection')}</SubHeader>
              <InputField
                name="encryption_client_key"
                labelKey="outbounds.encClientKey"
                tooltipKey="outbounds.encClientKeyHint"
                rules={[{ required: true, message: t('outbounds.encClientKeyRequired') }]}
              />
              <SideBySide>
                <Form.Item
                  name="encryption_xor_mode"
                  label={t('outbounds.encXorMode')}
                  style={{ flex: 1, marginBottom: 0 }}
                >
                  <Select
                    options={[
                      { value: 'native', label: 'native' },
                      { value: 'xorpub', label: 'xorpub' },
                      { value: 'random', label: 'random' },
                    ]}
                  />
                </Form.Item>
                <Form.Item
                  name="encryption_padding"
                  label={t('outbounds.encPadding')}
                  tooltip={t('outbounds.encPaddingHint')}
                  style={{ flex: 1, marginBottom: 0 }}
                >
                  <Input placeholder="100-111-1111.75-0-111" />
                </Form.Item>
              </SideBySide>
            </>
          )}
        </>
      )}

      {isHysteria && (
        <InputField
          name="hysteria_auth"
          labelKey="outbounds.hysteriaAuth"
          tooltipKey="outbounds.hysteriaAuthHint"
          rules={[{ required: true, message: t('outbounds.hysteriaAuthRequired') }]}
        />
      )}

      {isHysteria && (
        <>
          <SubHeader>{t('outbounds.hyQuicSection')}</SubHeader>
          <Form.Item
            name="hy_congestion"
            label={t('outbounds.hyCongestion')}
            tooltip={t('outbounds.hyCongestionHint')}
          >
            <Select
              options={[
                { value: '', label: t('outbounds.hyCongestionDefault') },
                { value: 'bbr', label: 'BBR' },
                { value: 'brutal', label: 'Brutal' },
                { value: 'force-brutal', label: 'Force Brutal' },
                { value: 'reno', label: 'Reno' },
              ]}
            />
          </Form.Item>
          {hyCongestion === 'bbr' && (
            <Form.Item
              name="hy_bbr_profile"
              label={t('inbounds.quicBbrProfile')}
              tooltip={t('inbounds.quicBbrProfileHint')}
            >
              <Select options={bbrProfileSelectOptions(t)} />
            </Form.Item>
          )}
          {(hyCongestion === 'brutal' || hyCongestion === 'force-brutal') && (
            <>
              <SideBySide>
                <Form.Item
                  name="hy_brutal_up_mbps"
                  label={t('outbounds.hyBrutalUp')}
                  tooltip={t('outbounds.hyBrutalHint')}
                  style={{ flex: 1 }}
                >
                  <InputNumber min={1} placeholder="100" />
                </Form.Item>
                <Form.Item
                  name="hy_brutal_down_mbps"
                  label={t('outbounds.hyBrutalDown')}
                  style={{ flex: 1 }}
                >
                  <InputNumber min={1} placeholder="100" />
                </Form.Item>
              </SideBySide>
              <Form.Item
                name="hy_brutal_no_loss_comp"
                label={t('inbounds.quicBrutalNoLossComp')}
                tooltip={t('inbounds.quicBrutalNoLossCompHint')}
                valuePropName="checked"
              >
                <Switch />
              </Form.Item>
            </>
          )}
          <SideBySide>
            <Form.Item
              name="hy_keep_alive_secs"
              label={t('outbounds.hyKeepAlive')}
              tooltip={t('outbounds.hyKeepAliveHint')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder="10" />
            </Form.Item>
            <Form.Item
              name="hy_max_idle_secs"
              label={t('outbounds.hyMaxIdle')}
              tooltip={t('outbounds.hyMaxIdleHint')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder="30" />
            </Form.Item>
          </SideBySide>
          <SideBySide>
            <Form.Item
              name="hy_init_stream_window"
              rules={windowRules}
              label={t('outbounds.hyInitStreamWindow')}
              tooltip={t('outbounds.hyWindowHint')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder={windowPlaceholder} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="hy_max_stream_window"
              rules={windowRules}
              label={t('outbounds.hyMaxStreamWindow')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder={windowPlaceholder} style={{ width: '100%' }} />
            </Form.Item>
          </SideBySide>
          <SideBySide>
            <Form.Item
              name="hy_init_conn_window"
              rules={windowRules}
              label={t('outbounds.hyInitConnWindow')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder={windowPlaceholder} style={{ width: '100%' }} />
            </Form.Item>
            <Form.Item
              name="hy_max_conn_window"
              rules={windowRules}
              label={t('outbounds.hyMaxConnWindow')}
              style={{ flex: 1 }}
            >
              <InputNumber min={0} placeholder={windowPlaceholder} style={{ width: '100%' }} />
            </Form.Item>
          </SideBySide>
          <Form.Item
            name="hy_disable_pmtud"
            label={t('inbounds.quicDisablePathMtu')}
            tooltip={t('inbounds.quicDisablePathMtuHint')}
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="hy_disable_gso"
            label={t('inbounds.quicDisableGso')}
            tooltip={t('inbounds.quicDisableGsoHint')}
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="hy_disable_stateless_reset"
            label={t('inbounds.quicDisableStatelessReset')}
            tooltip={t('inbounds.quicDisableStatelessResetHint')}
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>
          <Form.Item
            name="hy_disable_chrome_parrot"
            label={t('outbounds.hyDisableChromeParrot')}
            tooltip={t('outbounds.hyDisableChromeParrotHint')}
            valuePropName="checked"
          >
            <Switch />
          </Form.Item>

          <SubHeader>{t('hop.section')}</SubHeader>
          <PortHoppingFields side="client" />
        </>
      )}

      <SideBySide>
        {!isHysteria && (
          <Form.Item
            name="network"
            label={t('outbounds.network')}
            style={{ flex: 1 }}
          >
            <Select options={NETWORK_OPTIONS} />
          </Form.Item>
        )}
        <Form.Item name="security" label={t('outbounds.security')} style={{ flex: 1 }}>
          <Select options={isHysteria ? HYSTERIA_SECURITY_OPTIONS : SECURITY_OPTIONS} />
        </Form.Item>
      </SideBySide>

      {/* Transport sub-fields (VLESS only — hysteria IS its own transport) */}
      {!isHysteria && network === 'ws' && (
        <>
          <SubHeader>{t('outbounds.transportWs')}</SubHeader>
          <InputField name="ws_path" labelKey="outbounds.wsPath" />
          <InputField name="ws_host" labelKey="outbounds.wsHost" last />
          <Section itemKey="ws-adv" labelKey="outbounds.advanced">
            <Form.Item
              label={t('outbounds.wsHeaders')}
              tooltip={t('outbounds.wsHeadersHint')}
            >
              <HeaderListField name="ws_headers" />
            </Form.Item>
            <Form.Item
              name="ws_heartbeat_period"
              label={t('outbounds.wsHeartbeat')}
              tooltip={t('outbounds.wsHeartbeatHint')}
              style={{ marginBottom: 0 }}
            >
              <InputNumber min={0} max={3600} />
            </Form.Item>
          </Section>
        </>
      )}
      {!isHysteria && network === 'xhttp' && (
        <>
          <SubHeader>{t('outbounds.transportXhttp')}</SubHeader>
          <InputField name="xhttp_path" labelKey="outbounds.xhttpPath" />
          <InputField name="xhttp_host" labelKey="outbounds.xhttpHost" />
          <SelectField name="xhttp_mode" labelKey="outbounds.xhttpMode" options={XHTTP_MODE_OPTIONS} />
          <Section itemKey="xhttp-adv" labelKey="outbounds.xhttpAdv">
            <Form.Item
              label={t('outbounds.xhttpHeaders')}
              tooltip={t('outbounds.xhttpHeadersHint')}
            >
              <HeaderListField name="xhttp_headers" />
            </Form.Item>
            <InputField
              name="xhttp_x_padding_bytes"
              labelKey="outbounds.xhttpPaddingBytes"
              tooltipKey="outbounds.xhttpPaddingBytesHint"
            />
            <SwitchField
              name="xhttp_x_padding_obfs_mode"
              labelKey="outbounds.xhttpObfs"
              tooltipKey="outbounds.xhttpObfsHint"
            />
            {xhttpObfs && (
              <>
                <SideBySide>
                  <Form.Item
                    name="xhttp_x_padding_placement"
                    label={t('outbounds.xhttpPadPlacement')}
                    style={{ flex: 1 }}
                  >
                    <Input placeholder="header" />
                  </Form.Item>
                  <Form.Item
                    name="xhttp_x_padding_key"
                    label={t('outbounds.xhttpPadKey')}
                    style={{ flex: 1 }}
                  >
                    <Input />
                  </Form.Item>
                </SideBySide>
                <SideBySide>
                  <Form.Item
                    name="xhttp_x_padding_header"
                    label={t('outbounds.xhttpPadHeader')}
                    style={{ flex: 1 }}
                  >
                    <Input />
                  </Form.Item>
                  <Form.Item
                    name="xhttp_x_padding_method"
                    label={t('outbounds.xhttpPadMethod')}
                    style={{ flex: 1 }}
                  >
                    <Input placeholder="GET" />
                  </Form.Item>
                </SideBySide>
              </>
            )}
            <SideBySide>
              <Form.Item
                name="xhttp_session_placement"
                label={t('outbounds.xhttpSessionPlacement')}
                style={{ flex: 1 }}
              >
                <Input placeholder="path" />
              </Form.Item>
              <Form.Item
                name="xhttp_session_key"
                label={t('outbounds.xhttpSessionKey')}
                style={{ flex: 1 }}
              >
                <Input />
              </Form.Item>
            </SideBySide>
            <SideBySide>
              <Form.Item
                name="xhttp_session_id_table"
                label={t('outbounds.xhttpSessionTable')}
                tooltip={t('outbounds.xhttpSessionTableHint')}
                style={{ flex: 1 }}
              >
                <Input placeholder="Base62" />
              </Form.Item>
              <Form.Item
                name="xhttp_session_id_length"
                label={t('outbounds.xhttpSessionLength')}
                style={{ flex: 1 }}
              >
                <Input placeholder="16-32" />
              </Form.Item>
            </SideBySide>
            <SideBySide>
              <Form.Item
                name="xhttp_seq_placement"
                label={t('outbounds.xhttpSeqPlacement')}
                style={{ flex: 1 }}
              >
                <Input placeholder="query" />
              </Form.Item>
              <Form.Item
                name="xhttp_seq_key"
                label={t('outbounds.xhttpSeqKey')}
                style={{ flex: 1 }}
              >
                <Input />
              </Form.Item>
            </SideBySide>
            <SideBySide>
              <Form.Item
                name="xhttp_uplink_data_placement"
                label={t('outbounds.xhttpUplinkPlacement')}
                style={{ flex: 1, marginBottom: 0 }}
              >
                <Input placeholder="body" />
              </Form.Item>
              <Form.Item
                name="xhttp_uplink_data_key"
                label={t('outbounds.xhttpUplinkKey')}
                style={{ flex: 1, marginBottom: 0 }}
              >
                <Input />
              </Form.Item>
            </SideBySide>
          </Section>
        </>
      )}

      {/* Security sub-fields (client side) */}
      {security === 'tls' && (
        <>
          <SubHeader>{t('outbounds.securityTls')}</SubHeader>
          <InputField
            name="tls_server_name"
            labelKey="outbounds.tlsServerName"
            tooltipKey="outbounds.tlsServerNameHint"
          />
          <Form.Item name="tls_alpn" label={t('outbounds.tlsAlpn')}>
            <Select mode="multiple" allowClear options={ALPN_OPTIONS} placeholder="http/1.1" />
          </Form.Item>
          <Form.Item
            name="tls_fingerprint"
            label={t('outbounds.fingerprint')}
            rules={[fingerprintRule(t('outbounds.fingerprintUnknown'))]}
          >
            <Select options={FINGERPRINT_OPTIONS} />
          </Form.Item>
          <Form.Item
            name="tls_verify_peer_cert_by_name"
            label={t('outbounds.tlsVcn')}
            tooltip={t('outbounds.tlsVcnHint')}
          >
            <Select mode="tags" allowClear placeholder="example.com" />
          </Form.Item>
          <Form.Item
            name="tls_pinned_peer_cert_sha256"
            label={t('outbounds.tlsPcs')}
            tooltip={t('outbounds.tlsPcsHint')}
            style={{ marginBottom: 0 }}
          >
            <Select mode="tags" allowClear placeholder="SHA-256 (hex / base64)" />
          </Form.Item>
          <Form.Item
            name="tls_ech_config_list"
            label={t('outbounds.tlsEch')}
            tooltip={t('outbounds.tlsEchHint')}
            style={{ marginTop: 16, marginBottom: 0 }}
          >
            <Input.TextArea autoSize={{ minRows: 1, maxRows: 4 }} allowClear spellCheck={false} />
          </Form.Item>
          <Form.Item
            name="tls_ca_certificates"
            label={t('outbounds.tlsCa')}
            tooltip={t('outbounds.tlsCaHint')}
            rules={[
              {
                validator: (_, value?: string) => {
                  const pem = value?.trim() ?? '';
                  if (!pem) return Promise.resolve();
                  if (pem.includes('PRIVATE KEY'))
                    return Promise.reject(new Error(t('outbounds.tlsCaHasKey')));
                  if (!pem.includes('-----BEGIN CERTIFICATE-----'))
                    return Promise.reject(new Error(t('outbounds.tlsCaNotPem')));
                  return Promise.resolve();
                },
              },
            ]}
            style={{ marginTop: 16, marginBottom: hasTlsCa ? 12 : 0 }}
          >
            <Input.TextArea
              autoSize={{ minRows: 1, maxRows: 6 }}
              allowClear
              spellCheck={false}
              placeholder="-----BEGIN CERTIFICATE-----"
            />
          </Form.Item>
          {hasTlsCa && (
            <SwitchField
              name="tls_disable_system_root"
              labelKey="outbounds.tlsCaOnly"
              tooltipKey="outbounds.tlsCaOnlyHint"
              last
            />
          )}
        </>
      )}
      {security === 'reality' && (
        <>
          <SubHeader>{t('outbounds.securityReality')}</SubHeader>
          <InputField
            name="reality_server_name"
            labelKey="outbounds.realityServerName"
            tooltipKey="outbounds.realityServerNameHint"
            rules={[{ required: true, message: t('outbounds.realityServerNameRequired') }]}
          />
          <InputField
            name="reality_public_key"
            labelKey="outbounds.realityPublicKey"
            tooltipKey="outbounds.realityPublicKeyHint"
            rules={[{ required: true, message: t('outbounds.realityPublicKeyRequired') }]}
          />
          <InputField
            name="reality_short_id"
            labelKey="outbounds.realityShortId"
            tooltipKey="outbounds.realityShortIdHint"
          />
          <SideBySide>
            <Form.Item
              name="reality_fingerprint"
              label={t('outbounds.fingerprint')}
              rules={[fingerprintRule(t('outbounds.fingerprintUnknown'))]}
              style={{ flex: 1, marginBottom: 0 }}
            >
              <Select options={FINGERPRINT_OPTIONS} />
            </Form.Item>
            <Form.Item
              name="reality_spider_x"
              label={t('outbounds.realitySpiderX')}
              style={{ flex: 1, marginBottom: 0 }}
            >
              <Input placeholder="/" />
            </Form.Item>
          </SideBySide>
        </>
      )}

      {/* Mux */}
      <Section itemKey="mux" labelKey="outbounds.muxSection">
        <SwitchField name="mux_enabled" labelKey="outbounds.muxEnabled" />
        <Form.Item
          name="mux_concurrency"
          label={t('outbounds.muxConcurrency')}
          tooltip={t('outbounds.muxConcurrencyHint')}
          style={{ marginBottom: 0 }}
        >
          <InputNumber />
        </Form.Item>
      </Section>

      {/* FinalMask — mirror the upstream's socket obfuscation (reuses the
          inbound tab; Sudoku/Noise must match the server or it drops). */}
      <Section itemKey="finalmask" labelKey="outbounds.finalmaskSection">
        <FinalMaskTab
          // Outbound spelling of the same fold: this form says `hysteria`
          // where the inbound one says `hysteria2`, and pins `network` to
          // 'tcp' for it.
          transport={isHysteria ? 'hysteria' : (network ?? 'tcp')}
          security={security ?? 'none'}
          side="outbound"
        />
      </Section>

      {/* Advanced */}
      <Section itemKey="advanced" labelKey="outbounds.advancedSection">
        <InputField
          name="send_through"
          labelKey="outbounds.sendThrough"
          tooltipKey="outbounds.sendThroughHint"
        />
        <InputField
          name="proxy_tag"
          labelKey="outbounds.proxyTag"
          tooltipKey="outbounds.proxyTagHint"
          last
        />
      </Section>
    </Form>
  );
});
