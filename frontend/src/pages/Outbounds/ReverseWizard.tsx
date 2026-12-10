//! Reverse-pair wizard — a guided flow to stand up a VLESS Reverse Proxy pair
//! without hand-syncing uuid / transport / Reality keys / tag between two
//! servers. It orchestrates existing endpoints; there is no new backend.
//!
//! Role is chosen up front. PORTAL (public server): pick a VLESS inbound,
//! create a reverse client on it, optionally auto-add a routing rule that sends
//! traffic into the tunnel, then hand back an invite link (the client's
//! share-link, which now carries `reverse=<tag>`). BRIDGE (server behind NAT):
//! paste that invite, which fills a VLESS outbound (address / uuid / transport /
//! security / reverse tag) via the same Import path the outbound form uses, then
//! create it. Both ends finish with an optional "Apply (restart xray)" — reverse
//! is core config, so it only comes up on restart.
//!
//! PAIR: both ends from here. The portal steps run on one server, the invite
//! goes straight into the bridge on the other, and the last step restarts xray
//! on both — no link to carry, no login on the other panel.
//!
//! An end is any server this panel reaches: itself, or a node through it
//! (`/api/nodes/{id}/api/…`). The wizard works on the server the Outbounds page
//! is switched to (`useApiScope`), so a node's portal or bridge is set up from
//! here too, and a pair joins it with any other: this panel or another node.
//!
//! Mounted only while open (Outbounds renders it conditionally), so every run
//! starts from fresh state — no reset plumbing.

import { App, Alert, Button, Form, Grid, Input, Modal, Radio, Select, Space, Steps, Typography, theme } from 'antd';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useCallback, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useLoadState } from '@/api/loadState';
import { LOCAL_SCOPE, scopeFor, useApiScope, type ApiScope } from '@/api/scope';
import { LoadError } from '@/components/LoadState';
import { uuid } from '@/lib/id';
import type {
  Client,
  CustomOutbound,
  Inbound,
  NodeView,
  PanelSettings,
  RoutingRule,
  ShareLinkResponse,
} from '@/api/types';
import { mergePanelSettings } from '@/lib/panelSettings';
import { reportRouting } from '@/lib/routingReport';
import type { RoutingApplyResult } from '@/lib/routingReport';
import { LinkParseError, parseOutboundLink } from './parseLink';
import { OUTBOUND_DEFAULTS, formToOutbound, type OutboundFormValues } from './form';

type Role = 'portal' | 'bridge' | 'pair';
type TunnelMode = 'all' | 'domain' | 'none';
/** In a pair: which end the portal is on — the server the page is on, or the
 *  other one. */
type PortalOn = 'here' | 'peer';
/** The pair's other end when it is this panel, picked from a node's page. */
const THIS_PANEL = ':panel';

/** This panel gives a call it passes to a node up to 30 s (an xray restart
 *  there takes a while); wait a little longer, so its answer always arrives —
 *  a call given up on here could still land there. */
const NODE_CALL_TIMEOUT = 40_000;
/** Request options for a call to the panel at `base` ('' = this one). */
const callOpts = (base: string) => (base ? { timeout: NODE_CALL_TIMEOUT } : undefined);

export function ReverseWizard({
  open,
  onClose,
  afterClose,
}: {
  /** Drives the Modal so antd can animate the dismissal. */
  open: boolean;
  onClose: () => void;
  /** Fires once the close animation has finished — the parent unmounts here. */
  afterClose: () => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const { token } = theme.useToken();
  const isMobile = !Grid.useBreakpoint().md;
  const qc = useQueryClient();
  const [role, setRole] = useState<Role | null>(null);
  const [step, setStep] = useState(0); // 0 role, 1 setup, 2 result

  // --- portal state ---
  const [inboundId, setInboundId] = useState<string | undefined>();
  const [reverseTag, setReverseTag] = useState('tunnel-home');
  const [email, setEmail] = useState('bridge-node');
  const [tunnelMode, setTunnelMode] = useState<TunnelMode>('all');
  const [domains, setDomains] = useState<string[]>([]);
  const [invite, setInvite] = useState('');
  // Resume markers so a retry after a partial failure doesn't re-create the
  // client (unique inbound_id+email → 409, orphan) or double-add the rule.
  const createdIdRef = useRef<string | null>(null);
  const ruleIdRef = useRef<string | null>(null);

  // --- bridge state ---
  const [linkText, setLinkText] = useState('');
  const [parsed, setParsed] = useState<Partial<OutboundFormValues> | null>(null);
  const [localTag, setLocalTag] = useState('');

  // --- pair state (this server ↔ another) ---
  const [peerId, setPeerId] = useState<string | undefined>();
  const [portalOn, setPortalOn] = useState<PortalOn>('here');
  const [pairAddr, setPairAddr] = useState('');
  const inviteRef = useRef<string | null>(null);
  const bridgeDoneRef = useRef(false);

  // The server the page is on: this panel, or a node through it. A portal or
  // a bridge is set up there; a pair joins it with the end picked below.
  const here = useApiScope();
  // Same key as the Nodes page.
  const nodesQ = useQuery<NodeView[]>({
    queryKey: ['nodes'],
    queryFn: async () => (await apiClient.get<NodeView[]>('/nodes', { timeout: 20_000 })).data,
  });
  const nodes = nodesQ.data ?? [];
  // A pair's other end: any server but this one — every node, and this panel
  // too from a node's page. No other end, no pair.
  const peers = [
    ...(here.node ? [{ id: THIS_PANEL, name: t('reverse.thisServerTitle'), online: true }] : []),
    ...nodes
      .filter((n) => n.id !== here.node?.id)
      .map((n) => ({ id: n.id, name: n.name, online: n.status.state === 'online' })),
  ];
  const peer: ApiScope | null =
    peerId === undefined
      ? null
      : peerId === THIS_PANEL
        ? LOCAL_SCOPE
        : scopeFor({ id: peerId, name: nodes.find((n) => n.id === peerId)?.name ?? '' });
  /** A server as a sentence names it; `titleOf` where the name starts a line. */
  const nameOf = (s: ApiScope) => s.node?.name ?? t('reverse.thisServer');
  const titleOf = (s: ApiScope) => s.node?.name ?? t('reverse.thisServerTitle');
  // Where each end's calls go. Outside a pair both are the page's server; in
  // one, the portal's side is picked and the bridge takes the other. `null`
  // until the other end is chosen.
  const portal = role !== 'pair' || portalOn === 'here' ? here : peer;
  const bridge = role !== 'pair' || portalOn === 'peer' ? here : peer;

  // The portal's inbound is picked on the portal's side.
  const portalBase = portal?.base ?? '';
  const inboundsQ = useQuery<Inbound[]>({
    queryKey: (portal ?? here).key('inbounds'),
    queryFn: async () =>
      (await apiClient.get<Inbound[]>(`${portalBase}/inbounds`, callOpts(portalBase))).data,
    enabled: portal !== null,
  });
  const state = useLoadState(portal ? [inboundsQ] : []);
  const vlessInbounds = portal
    ? (inboundsQ.data ?? []).filter((i) => i.protocol.kind === 'vless')
    : [];

  // Progress markers belong to one target: a different role, node or side
  // starts clean.
  const resetProgress = () => {
    createdIdRef.current = null;
    ruleIdRef.current = null;
    inviteRef.current = null;
    bridgeDoneRef.current = false;
    setInboundId(undefined);
  };
  const pickRole = (val: Role) => {
    if (val !== role) resetProgress();
    setRole(val);
  };

  // Measure the current step's body so the modal animates its height between
  // steps instead of snapping when a short step gives way to the tall portal
  // form — see `.app-reverse-body`. Wired via a callback ref, not an effect: the
  // observer must attach the moment the node actually mounts, and a plain effect
  // can fire before antd's modal-appear motion has attached the content (leaving
  // it unmeasured, so the height never animates). The observer then tracks every
  // height change — switching steps or revealing a field within one. Runs on
  // mobile too: when a step is taller than the viewport the modal body
  // (maxHeight + overflowY:auto) scrolls, so the hidden overflow never clips.
  const [bodyHeight, setBodyHeight] = useState<number>();
  const observerRef = useRef<ResizeObserver | null>(null);
  const measureRef = useCallback((node: HTMLDivElement | null) => {
    observerRef.current?.disconnect();
    if (!node) return;
    setBodyHeight(node.offsetHeight);
    const ro = new ResizeObserver(() => setBodyHeight(node.offsetHeight));
    ro.observe(node);
    observerRef.current = ro;
  }, []);

  /** The portal on the panel at `base` ('' = this one): the reverse client, the
   *  routing rule, then the invite. Each step is done once — a retry after a
   *  later failure picks up where it stopped. */
  const setUpPortal = async (base: string) => {
    const tag = reverseTag.trim();
    // 1) reverse client (portal endpoint). Created once — a retry after a
    //    later-step failure reuses the id instead of re-POSTing, which would
    //    409 on the unique (inbound_id, email) index and strand an orphan.
    let clientId = createdIdRef.current;
    if (!clientId) {
      clientId = (
        await apiClient.post<Client>(
          `${base}/inbounds/${inboundId}/clients`,
          {
            email: email.trim(),
            uuid: null,
            auth: null,
            flow: null,
            reverse_tag: tag,
            note: null,
            traffic_limit_bytes: null,
            expires_at: null,
          },
          callOpts(base),
        )
      ).data.id;
      createdIdRef.current = clientId;
    }
    // 2) optional routing rule sending traffic into the tunnel (added once).
    //    Must come AFTER the client exists — the tag only becomes a legal
    //    target once a client carries it (valid_rule_targets checks live rows).
    //    Its id is kept across retries and looked for first: a save can land
    //    and still fail to answer (an error after the write, a node timing
    //    out), and a blind retry would add the rule twice.
    const ruleId = (ruleIdRef.current ??= uuid());
    const cur =
      tunnelMode === 'none'
        ? null
        : (await apiClient.get<PanelSettings>(`${base}/settings/panel`, callOpts(base))).data;
    if (cur && !cur.xray_custom_rules.some((r) => r.id === ruleId)) {
      const rule: RoutingRule = {
        id: ruleId,
        enabled: true,
        name: t('reverse.ruleName', { tag }),
        domain: tunnelMode === 'domain' ? domains.map((d) => d.trim()).filter(Boolean) : [],
        ip: [],
        source_ip: [],
        port: '',
        source_port: '',
        // 'all' needs an explicit matcher — xray rejects a condition-less
        // rule ("no effective fields") and bricks the restart. tcp+udp
        // catches every connection.
        network: tunnelMode === 'all' ? ['tcp', 'udp'] : [],
        protocol: [],
        inbound_tag: [],
        local_os: [],
        user: [],
        outbound_tag: tag,
      };
      // This PUT always changes routing fields, so it always drives a live
      // push. Report the outcome, but keep going either way: the invite link
      // is about the client and stays valid, and the step this leads to is the
      // "Apply (restart xray)" button — which regenerates the config from the
      // database and is exactly the remedy for a rule the live router didn't
      // take. Stopping here would hide the link and leave no path forward.
      const res = await apiClient.put<RoutingApplyResult>(
        `${base}/settings/panel`,
        mergePanelSettings(cur, {
          xray_custom_rules: [...cur.xray_custom_rules, rule],
          xray_rule_order: [...cur.xray_rule_order, rule.id],
        }),
        callOpts(base),
      );
      reportRouting(res.data ?? {}, message, t);
    }
    // 3) invite = the client's share-link, which now carries reverse=<tag>.
    const share = `${base}/clients/${clientId}/share-link`;
    return (await apiClient.get<ShareLinkResponse>(share, callOpts(base))).data.link;
  };

  /** The bridge on the panel at `base` ('' = this one): an outbound made from
   *  the portal's invite, under `tag`. */
  const addBridge = async (base: string, imported: Partial<OutboundFormValues>, tag: string) => {
    const values: OutboundFormValues = {
      ...OUTBOUND_DEFAULTS,
      ...imported,
      tag,
      enabled: true,
    };
    const ob = formToOutbound(values, null);
    const cur = (await apiClient.get<CustomOutbound[]>(`${base}/outbounds`, callOpts(base))).data;
    await apiClient.put(`${base}/outbounds`, [...cur, ob], callOpts(base));
  };

  /** Fresh lists from a server just written to. A node's all sit under its
   *  own prefix; this panel's are the pages' own keys. */
  const refresh = (s: ApiScope) => {
    if (s.node) {
      qc.invalidateQueries({ queryKey: s.key() });
      return;
    }
    // Prefix invalidation so the Clients page's filtered table cache
    // (['clients-global', inboundId]) refreshes too, not just the unfiltered one.
    qc.invalidateQueries({ queryKey: ['clients-global'] });
    qc.invalidateQueries({ queryKey: ['panel-settings'] });
    qc.invalidateQueries({ queryKey: ['outbounds'] });
  };

  const createPortal = useMutation({
    mutationFn: () => setUpPortal(here.base),
    onSuccess: (link) => {
      setInvite(link);
      setStep(2);
      refresh(here);
    },
    onError: (e: unknown) => message.error(apiErrorMessage(e) ?? t('reverse.createPortalFailed')),
  });

  const createBridge = useMutation({
    mutationFn: async () => {
      if (!parsed) throw new Error('no imported link');
      await addBridge(here.base, parsed, localTag.trim());
    },
    onSuccess: () => {
      setStep(2);
      refresh(here);
    },
    onError: (e: unknown) => message.error(apiErrorMessage(e) ?? t('reverse.createBridgeFailed')),
  });

  const createPair = useMutation({
    mutationFn: async () => {
      if (!portal || !bridge) throw new Error('no second server');
      // The portal first: the bridge is made from its invite. The invite is
      // kept, so a retry after a failed bridge does not redo the portal.
      const link = inviteRef.current ?? (await setUpPortal(portal.base));
      inviteRef.current = link;
      const imported = parseOutboundLink(link);
      if (!bridgeDoneRef.current) {
        await addBridge(bridge.base, imported, reverseTag.trim());
        bridgeDoneRef.current = true;
      }
      return `${imported.address}:${imported.port}`;
    },
    onSuccess: (addr) => {
      setPairAddr(addr);
      setStep(2);
      refresh(here);
      if (peer) refresh(peer);
    },
    onError: (e: unknown) => message.error(apiErrorMessage(e) ?? t('reverse.createPairFailed')),
  });

  const restart = useMutation({
    mutationFn: async () => apiClient.post(`${here.base}/xray/restart`, undefined, callOpts(here.base)),
    onSuccess: () => message.success(t('reverse.restarted')),
    onError: (e: unknown) => message.error(apiErrorMessage(e) ?? t('reverse.restartFailed')),
  });

  // A pair: both ends at once, and one failing does not hold up the other.
  const pairEnds = peer ? [here, peer] : [here];
  const restartBoth = useMutation({
    mutationFn: () =>
      Promise.allSettled(
        pairEnds.map((s) => apiClient.post(`${s.base}/xray/restart`, undefined, callOpts(s.base))),
      ),
    onSuccess: (results) => {
      let failed = false;
      results.forEach((r, i) => {
        if (r.status === 'rejected') {
          failed = true;
          message.error(
            t('reverse.restartFailedOn', {
              server: titleOf(pairEnds[i]),
              error: apiErrorMessage(r.reason) ?? t('reverse.restartFailed'),
            }),
          );
        }
      });
      if (!failed) message.success(t('reverse.restartedBoth'));
    },
  });

  const importLink = () => {
    try {
      const p = parseOutboundLink(linkText.trim());
      setParsed(p);
      setLocalTag(p.reverse_tag?.trim() || 'tunnel-home');
      if (!p.reverse_tag) {
        message.warning(t('reverse.linkNoReverse'));
      } else {
        message.success(t('reverse.imported'));
      }
    } catch (e) {
      message.error(
        e instanceof LinkParseError ? t(e.i18nKey, e.params ?? {}) : t('reverse.linkParseError'),
      );
    }
  };

  // `hint` is mobile-only sub-copy (the compact header shows it under the step
  // title); antd Steps ignores the extra field on desktop.
  const steps = [
    {
      title: t('reverse.stepRole'),
      hint: peers.length > 0 ? t('reverse.stepRoleHintPair') : t('reverse.stepRoleHint'),
    },
    role === 'bridge'
      ? { title: t('reverse.stepPasteInvite'), hint: t('reverse.stepPasteInviteHint') }
      : role === 'pair'
        ? { title: t('reverse.stepSetupPair'), hint: t('reverse.stepSetupPairHint') }
        : { title: t('reverse.stepSetupPortal'), hint: t('reverse.stepSetupPortalHint') },
    {
      title: t('reverse.stepDone'),
      hint:
        role === 'bridge'
          ? t('reverse.stepDoneBridgeHint')
          : role === 'pair'
            ? t('reverse.stepDonePairHint')
            : t('reverse.stepDonePortalHint'),
    },
  ];

  // ---- step bodies ----
  // Big selectable cards (not Radio.Button — that only makes the tiny inner
  // control clickable, so a click on the card body wouldn't register).
  const roleCard = (val: Role, title: string, desc: string) => {
    const active = role === val;
    return (
      <div
        role="button"
        tabIndex={0}
        onClick={() => pickRole(val)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') pickRole(val);
        }}
        style={{
          flex: 1,
          padding: 16,
          cursor: 'pointer',
          borderRadius: token.borderRadiusLG,
          border: `1px solid ${active ? token.colorPrimary : token.colorBorder}`,
          background: active ? token.colorPrimaryBg : 'transparent',
          transition: 'border-color 0.2s, background 0.2s',
        }}
      >
        <Typography.Text strong>{title}</Typography.Text>
        <br />
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {desc}
        </Typography.Text>
      </div>
    );
  };

  const roleStep = (
    <div
      style={{
        display: 'flex',
        flexDirection: isMobile ? 'column' : 'row',
        gap: 12,
        width: '100%',
      }}
    >
      {roleCard('portal', t('reverse.rolePortal'), t('reverse.rolePortalDesc', { server: titleOf(here) }))}
      {roleCard('bridge', t('reverse.roleBridge'), t('reverse.roleBridgeDesc', { server: titleOf(here) }))}
      {peers.length > 0 &&
        roleCard(
          'pair',
          here.node ? t('reverse.rolePairFrom', { name: here.node.name }) : t('reverse.rolePair'),
          t('reverse.rolePairDesc'),
        )}
    </div>
  );

  // The portal's fields: on their own for a portal here, under the node and
  // side pickers for a pair.
  const portalFields = (
    <>
      {/* Without this the empty list is indistinguishable from a real one, and
          `notFoundContent` states outright that the server has no VLESS inbound
          — advice to go create a duplicate of one that already exists. Disable
          the Select on failure so that sentence cannot even be opened. */}
      <LoadError state={state} />
      <Form.Item label={t('reverse.inbound')} required tooltip={t('reverse.inboundHint')}>
        <Select
          value={inboundId}
          onChange={setInboundId}
          disabled={state.failed}
          placeholder={t('reverse.inboundPlaceholder')}
          options={vlessInbounds.map((i) => ({ value: i.id, label: `${i.tag} (:${i.port})` }))}
          notFoundContent={t('reverse.inboundNotFound')}
        />
      </Form.Item>
      <Form.Item label={t('reverse.tag')} required tooltip={t('reverse.tagHint')}>
        <Input value={reverseTag} onChange={(e) => setReverseTag(e.target.value)} placeholder="tunnel-home" />
      </Form.Item>
      <Form.Item label={t('reverse.clientLabel')} tooltip={t('reverse.clientLabelHint')}>
        <Input value={email} onChange={(e) => setEmail(e.target.value)} placeholder="bridge-node" />
      </Form.Item>
      <Form.Item label={t('reverse.tunnelMode')}>
        <Radio.Group value={tunnelMode} onChange={(e) => setTunnelMode(e.target.value as TunnelMode)}>
          <Radio value="all">{t('reverse.tunnelAll')}</Radio>
          <Radio value="domain">{t('reverse.tunnelDomain')}</Radio>
          <Radio value="none">{t('reverse.tunnelLater')}</Radio>
        </Radio.Group>
      </Form.Item>
      {tunnelMode === 'domain' && (
        <Form.Item label={t('reverse.domains')}>
          <Select mode="tags" value={domains} onChange={setDomains} placeholder={t('reverse.domainsPlaceholder')} tokenSeparators={[',', ' ']} />
        </Form.Item>
      )}
      {tunnelMode === 'all' && (
        <Alert type="warning" showIcon title={t('reverse.alertAll')} style={{ marginBottom: 8 }} />
      )}
      {tunnelMode === 'none' && (
        <Alert type="info" showIcon title={t('reverse.alertNone')} style={{ marginBottom: 8 }} />
      )}
    </>
  );

  const portalSetup = <Form layout="vertical">{portalFields}</Form>;

  const pairSetup = (
    <Form layout="vertical">
      {/* From this panel the other end is always a node; from a node's page
          it can be this panel too. */}
      <Form.Item label={here.node ? t('reverse.peer') : t('reverse.node')} required>
        <Select
          value={peerId}
          onChange={(v: string) => {
            resetProgress();
            setPeerId(v);
          }}
          placeholder={here.node ? t('reverse.peerPlaceholder') : t('reverse.nodePlaceholder')}
          options={peers.map((p) => ({
            value: p.id,
            label: p.online ? p.name : `${p.name} (${t('reverse.nodeDown')})`,
            // Both ends are written now: one that does not answer cannot be.
            disabled: !p.online,
          }))}
        />
      </Form.Item>
      <Form.Item label={t('reverse.portalOn')} tooltip={t('reverse.portalOnHint')}>
        <Radio.Group
          value={portalOn}
          onChange={(e) => {
            resetProgress();
            setPortalOn(e.target.value as PortalOn);
          }}
        >
          {/* The servers by name; the bridge takes the other one. */}
          <Radio value="here">{titleOf(here)}</Radio>
          <Radio value="peer">
            {peer ? titleOf(peer) : here.node ? t('reverse.peer') : t('reverse.node')}
          </Radio>
        </Radio.Group>
      </Form.Item>
      {portalFields}
    </Form>
  );

  const portalResult = (
    <Space orientation="vertical" style={{ width: '100%' }} size="middle">
      <Alert type="success" showIcon title={t('reverse.portalCreated')} />
      <div>
        <Typography.Text type="secondary">{t('reverse.inviteHint')}</Typography.Text>
        <Input.TextArea value={invite} readOnly autoSize={{ minRows: 3, maxRows: 6 }} style={{ marginTop: 4, fontFamily: 'var(--font-mono)', fontSize: 12 }} />
        <Typography.Text
          copyable={{ text: invite, tooltips: [t('reverse.copyInvite'), t('reverse.copied')] }}
          style={{ marginTop: 8, display: 'inline-block' }}
        >
          {t('reverse.copyInvite')}
        </Typography.Text>
      </div>
      <Alert type="info" showIcon title={t('reverse.applyHint')} />
      <Button type="primary" loading={restart.isPending} onClick={() => restart.mutate()}>
        {t('reverse.apply')}
      </Button>
    </Space>
  );

  const bridgeSetup = (
    <Space orientation="vertical" style={{ width: '100%' }} size="middle">
      <Form layout="vertical">
        <Form.Item label={t('reverse.inviteLink')} required>
          <Space.Compact style={{ width: '100%' }}>
            <Input
              value={linkText}
              onChange={(e) => {
                setLinkText(e.target.value);
                // Editing after an Import invalidates the parsed result — force a
                // re-Import so Create bridge can't silently use the old link.
                setParsed(null);
              }}
              placeholder="vless://...&reverse=tunnel-home"
            />
            <Button onClick={importLink}>{t('reverse.import')}</Button>
          </Space.Compact>
        </Form.Item>
      </Form>
      {parsed && (
        <>
          <Alert
            type="success"
            showIcon
            title={
              <Space orientation="vertical" size={0}>
                <span>{t('reverse.portalSummary', { addr: `${parsed.address}:${parsed.port}` })}</span>
                <span>
                  {t('reverse.transportSummary', {
                    transport: parsed.network ?? 'tcp',
                    security: parsed.security ?? 'none',
                  })}
                </span>
              </Space>
            }
          />
          <Form layout="vertical">
            <Form.Item label={t('reverse.localTag')} tooltip={t('reverse.localTagHint')}>
              <Input value={localTag} onChange={(e) => setLocalTag(e.target.value)} placeholder="tunnel-home" />
            </Form.Item>
          </Form>
          <Alert
            type="warning"
            showIcon
            title={
              here.node
                ? t('reverse.alertBridgeExitOn', { name: here.node.name })
                : t('reverse.alertBridgeExit')
            }
          />
        </>
      )}
    </Space>
  );

  const bridgeResult = (
    <Space orientation="vertical" style={{ width: '100%' }} size="middle">
      <Alert type="success" showIcon title={t('reverse.bridgeCreated')} />
      <Alert type="info" showIcon title={t('reverse.applyHint')} />
      <Button type="primary" loading={restart.isPending} onClick={() => restart.mutate()}>
        {t('reverse.apply')}
      </Button>
    </Space>
  );

  const pairResult = (
    <Space orientation="vertical" style={{ width: '100%' }} size="middle">
      <Alert
        type="success"
        showIcon
        title={t('reverse.pairCreated', {
          portal: portal ? nameOf(portal) : '',
          bridge: bridge ? nameOf(bridge) : '',
          addr: pairAddr,
        })}
      />
      <Alert type="info" showIcon title={t('reverse.applyBothHint')} />
      <Button type="primary" loading={restartBoth.isPending} onClick={() => restartBoth.mutate()}>
        {t('reverse.applyBoth')}
      </Button>
    </Space>
  );

  const results = { portal: portalResult, bridge: bridgeResult, pair: pairResult };
  const setups = { portal: portalSetup, bridge: bridgeSetup, pair: pairSetup };
  const body = step === 0 || !role ? roleStep : step === 2 ? results[role] : setups[role];

  // ---- footer ----
  const canNextRole = role !== null;
  const canCreatePortal =
    !!inboundId &&
    reverseTag.trim() !== '' &&
    // 'By domain' needs at least one non-blank domain, else the rule has no
    // matcher and xray rejects it.
    (tunnelMode !== 'domain' || domains.some((d) => d.trim()));
  const canCreateBridge = !!parsed && localTag.trim() !== '';
  const canCreatePair = peer !== null && canCreatePortal;

  let footer: React.ReactNode;
  if (step === 0) {
    footer = [
      <Button key="cancel" onClick={onClose}>{t('common.cancel')}</Button>,
      <Button key="next" type="primary" disabled={!canNextRole} onClick={() => setStep(1)}>{t('common.next')}</Button>,
    ];
  } else if (step === 1) {
    footer = [
      <Button key="back" onClick={() => setStep(0)}>{t('common.back')}</Button>,
      role === 'bridge' ? (
        <Button key="create" type="primary" disabled={!canCreateBridge} loading={createBridge.isPending} onClick={() => createBridge.mutate()}>
          {t('reverse.createBridge')}
        </Button>
      ) : role === 'pair' ? (
        <Button key="create" type="primary" disabled={!canCreatePair} loading={createPair.isPending} onClick={() => createPair.mutate()}>
          {t('reverse.createPair')}
        </Button>
      ) : (
        <Button key="create" type="primary" disabled={!canCreatePortal} loading={createPortal.isPending} onClick={() => createPortal.mutate()}>
          {t('reverse.createPortal')}
        </Button>
      ),
    ];
  } else {
    footer = [<Button key="done" type="primary" onClick={onClose}>{t('common.done')}</Button>];
  }

  return (
    <Modal
      open={open}
      afterClose={afterClose}
      onCancel={onClose}
      title={here.node ? `${t('reverse.title')} · ${here.node.name}` : t('reverse.title')}
      width={isMobile ? '100%' : 720}
      style={isMobile ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 } : undefined}
      styles={{
        body: isMobile ? { maxHeight: 'calc(100dvh - 180px)', overflowY: 'auto' } : undefined,
      }}
      // Every other modal in the panel dismisses on an outside click, and the
      // role step should too — nothing has been entered yet. From step 1 on
      // there is real work to lose: the typed setup, and on step 2 the invite
      // string that has to be pasted on the bridge server and is not shown
      // again anywhere. Esc is gated the same way; leaving it open while
      // blocking the mask (as before) protected nothing, since Esc discarded
      // the invite just as easily.
      mask={{ closable: step === 0 }}
      keyboard={step === 0}
      footer={footer}
    >
      {isMobile ? (
        // Full vertical Steps eat half the screen on a phone and push the body
        // out of view. A segment bar shows progress in one line; the step title
        // and a short hint tell the operator where they are and what to do.
        <div style={{ marginBottom: 16 }}>
          <div style={{ display: 'flex', gap: 6, marginBottom: 10 }}>
            {steps.map((s, i) => (
              <div
                key={s.title}
                style={{
                  flex: 1,
                  height: 4,
                  borderRadius: 4,
                  background: i <= step ? token.colorPrimary : token.colorFillSecondary,
                  transition: 'background 0.3s',
                }}
              />
            ))}
          </div>
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
            {t('reverse.stepCounter', { n: step + 1, total: steps.length })}
          </Typography.Text>
          <br />
          <Typography.Text strong style={{ fontSize: 16 }}>
            {steps[step].title}
          </Typography.Text>
          <br />
          <Typography.Text type="secondary" style={{ fontSize: 13 }}>
            {steps[step].hint}
          </Typography.Text>
        </div>
      ) : (
        <Steps current={step} items={steps} size="small" style={{ marginBottom: 20 }} />
      )}
      <div className="app-reverse-body" style={{ height: bodyHeight }}>
        <div ref={measureRef}>
          <div key={step} className="app-reverse-step">
            {body}
          </div>
        </div>
      </div>
    </Modal>
  );
}
