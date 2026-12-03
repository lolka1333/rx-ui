//! The routing order, as the Rules page shows it: the operator's own rules and
//! the built-in rows the "Basic connections" settings produce, in one list that
//! xray evaluates top to bottom, first match wins. The api row is pinned first
//! and "everything else" closes the list; the rest can be reordered.
//!
//! The rows are laid out the way the inbound and outbound lists are — switch ·
//! name · what it matches · where it goes · actions — with a numbered column
//! after the switch, because here the order of the list is the evaluation
//! order. Edits flow through the parent form (value/onChange), so the page's
//! dirty bar and save path pick the rules up for free.
//!
//! Scope: one `outboundTag` per rule — a built-in exit, a custom outbound or a
//! reverse tunnel — the common matchers, reorder by drag or the row's arrows.
//! No balancers.

import {
  App,
  Button,
  Form,
  Grid,
  Input,
  Modal,
  Popconfirm,
  Popover,
  Segmented,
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
  ArrowDownOutlined,
  ArrowUpOutlined,
  CloudOutlined,
  DeleteOutlined,
  EditOutlined,
  FilterOutlined,
  HolderOutlined,
  PlusOutlined,
} from '@ant-design/icons';
import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type DragEvent,
} from 'react';
import { createPortal } from 'react-dom';
import { usePageShown } from '@/components/pageShown';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { useApiScope } from '@/api/scope';
import { useToolbarSlot } from '@/components/serverScopeHooks';
import { apiErrorMessage } from '@/api/errors';
import {
  BUILTIN_OUTBOUND_TAGS,
  needsIpv4,
  type BuiltinOutboundTag,
} from '@/lib/builtinOutbounds';
import { GEOIP_PRESETS, GEOSITE_PRESETS } from '@/lib/geoPresets';
import { activeSystemTokens, deriveRuleOrder } from '@/lib/ruleOrder';
import { uuid } from '@/lib/id';
import type {
  Client,
  CustomOutbound,
  Inbound,
  RoutingRule,
  SystemToken,
  WarpRequest,
} from '@/api/types';
// Reuse the inbound editor's form widgets so this modal matches the rest of
// the panel — compact 12px field spacing, pill ChipGroups, and the collapsible
// Section header used across the app's forms.
import { ChipGroup, Section } from '@/pages/Inbounds/widgets';

/** Colour per built-in target — antd's themed success/error/processing
 *  families, the same green/red/blue as elsewhere. Keyed by the shared tag
 *  union, so a built-in added there fails the build until it gets a colour. */
const TARGET_COLORS: Record<BuiltinOutboundTag, string> = {
  direct: 'success',
  blocked: 'error',
  'direct-ipv4': 'processing',
};

/** Targets a rule can route to, in the order the backend emits them.
 *  `direct-ipv4` only exists once an IPv4-force domain (or a rule targeting it)
 *  is configured — the backend grows that outbound on demand.
 *  Keep in sync with the backend's `VALID_RULE_TARGETS` (api/settings.rs). */
const TARGETS = BUILTIN_OUTBOUND_TAGS.map((value) => ({
  value,
  color: TARGET_COLORS[value],
}));

const targetColor = (tag: string): string =>
  TARGETS.find((tg) => tg.value === tag)?.color ?? 'default';

const presetFilter = (input: string, value?: unknown, label?: unknown): boolean => {
  const q = input.trim().toLowerCase();
  if (!q) return true;
  const v = typeof value === 'string' ? value.toLowerCase() : '';
  const l = typeof label === 'string' ? label.toLowerCase() : '';
  return v.includes(q) || l.includes(q);
};
// tcp/udp only, and `unix` is deliberately absent even though xray's own conf
// parser accepts it (`infra/conf/common.go` maps it to Network_UNIX). Client
// traffic through an inbound is never a unix socket, so the rule could not
// match anything — and the backend refuses to store it, because the two config
// paths disagree about what an unknown network means: the JSON emitter keeps it
// as a matcher that never fires, while the proto builder drops it and the rule
// then fires on EVERYTHING. Offering it here only produced rules that could not
// be saved — and, once saved by an older build, blocked every unrelated
// settings save until the rule was fixed.
const NETWORK_OPTIONS = ['tcp', 'udp'].map((v) => ({ value: v, label: v }));
const PROTOCOL_OPTIONS = ['http', 'tls', 'quic', 'bittorrent', 'dns'].map((v) => ({
  value: v,
  label: v,
}));

interface RuleFormValues {
  name?: string;
  outbound_tag: string;
  domain?: string[];
  ip?: string[];
  port?: string;
  network?: string[];
  protocol?: string[];
  // Advanced matchers.
  source_ip?: string[];
  source_port?: string;
  local_os?: string[];
  inbound_tag?: string[];
  user?: string[];
}

const EMPTY_RULE: RoutingRule = {
  id: '',
  enabled: true,
  name: '',
  domain: [],
  ip: [],
  source_ip: [],
  port: '',
  source_port: '',
  local_os: [],
  network: [],
  protocol: [],
  inbound_tag: [],
  user: [],
  outbound_tag: 'blocked',
};

/** Build the xray routing-rule object the backend would emit — also drives
 *  the live preview so the operator sees exactly what lands in config.json. */
function toXrayRule(v: RuleFormValues): Record<string, unknown> {
  const rule: Record<string, unknown> = { type: 'field' };
  const nonEmpty = (a?: string[]) => (a && a.length ? a : undefined);
  if (nonEmpty(v.domain)) rule.domain = v.domain;
  if (nonEmpty(v.ip)) rule.ip = v.ip;
  if (v.port?.trim()) rule.port = v.port.trim();
  if (nonEmpty(v.network)) rule.network = v.network;
  if (nonEmpty(v.protocol)) rule.protocol = v.protocol;
  if (nonEmpty(v.source_ip)) rule.source = v.source_ip;
  if (v.source_port?.trim()) rule.sourcePort = v.source_port.trim();
  if (nonEmpty(v.inbound_tag)) rule.inboundTag = v.inbound_tag;
  if (nonEmpty(v.user)) rule.user = v.user;
  if (nonEmpty(v.local_os)) rule.localOS = v.local_os;
  rule.outboundTag = v.outbound_tag || '';
  return rule;
}

const hasCondition = (v: RuleFormValues): boolean =>
  Boolean(
    v.domain?.length ||
      v.ip?.length ||
      v.port?.trim() ||
      v.network?.length ||
      v.protocol?.length ||
      v.source_ip?.length ||
      v.source_port?.trim() ||
      v.inbound_tag?.length ||
      v.user?.length ||
      // A rule matching only on the core's OS is still a rule with a
      // condition. Leaving it out here would let one be saved as if it had
      // none, and xray refuses a condition-less rule outright ("no effective
      // fields") — taking the whole restart down with it.
      v.local_os?.length,
  );

/** One kind of matcher plus its values, for the row summary. */
interface CondGroup {
  /** i18n key of the matcher's own field label, reused from the edit modal. */
  key: string;
  items: string[];
}

/**
 * A rule's conditions, grouped by matcher kind.
 *
 * The row used to flatten all nine matcher kinds into one undifferentiated
 * chip list, where `geosite:category-ru` (a domain) and `xhttp-via-de2` (an
 * inbound) looked identical and only the token syntax hinted at which was
 * which — and a bare `example.com`, a user email and a network name were
 * genuinely indistinguishable. Naming the kind is the information the row was
 * missing, and the row has the width to carry it.
 */
function summarizeGroups(rule: RoutingRule): CondGroup[] {
  const groups: CondGroup[] = [
    { key: 'settings.ruleDomain', items: rule.domain },
    { key: 'settings.ruleIp', items: rule.ip },
    { key: 'settings.ruleSourceIp', items: rule.source_ip },
    { key: 'settings.rulePort', items: rule.port ? [rule.port] : [] },
    { key: 'settings.ruleSourcePort', items: rule.source_port ? [rule.source_port] : [] },
    { key: 'settings.ruleNetwork', items: rule.network },
    { key: 'settings.ruleProtocol', items: rule.protocol },
    { key: 'settings.ruleInboundTag', items: rule.inbound_tag },
    { key: 'settings.ruleUser', items: rule.user },
    { key: 'settings.ruleLocalOs', items: rule.local_os ?? [] },
  ];
  return groups.filter((g) => g.items.length > 0);
}

/** Flat count of a rule's conditions — drives the overflow pill. */
const condCount = (groups: CondGroup[]): number =>
  groups.reduce((n, g) => n + g.items.length, 0);

/** Grouped condition list for the overflow / phone popovers — same kind
 *  labels as the row, so the two read alike. */
function GroupList({
  groups,
  t,
}: {
  groups: CondGroup[];
  t: (k: string) => string;
}) {
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 320 }}>
      {groups.map((g) => (
        <div key={g.key}>
          <div style={{ fontSize: 10.5, textTransform: 'uppercase', letterSpacing: '0.04em', opacity: 0.6, marginBottom: 4 }}>
            {t(g.key)}
          </div>
          <Space size={[6, 6]} wrap>
            {g.items.map((c) => (
              <Tag key={c} style={{ margin: 0 }}>
                {c}
              </Tag>
            ))}
          </Space>
        </div>
      ))}
    </div>
  );
}

/* How many chips fit is a question about the column, not about the viewport: a
   `geosite:category-ads-all` chip is three times the width of a `tcp` one, so a
   budget counted per breakpoint either wastes half the column or squeezes every
   chip into an ellipsis. These estimate a chip from its text — the mono face
   makes that reliable to a few pixels — and the column reports its own width. */
const CHIP_CHAR = 6.7;
const CHIP_PAD = 20;
const CHIP_GAP = 6;
/** Room kept for the "+N" pill, so it is never the thing that gets clipped. */
const OVERFLOW_PILL = 46;
/** Matches the cap in the stylesheet: past it a chip ellipsizes, so the
 *  estimate must stop growing too or the fitting would reserve room the chip
 *  never takes. */
const CHIP_MAX = 280;
const chipWidth = (text: string) => Math.min(text.length * CHIP_CHAR + CHIP_PAD, CHIP_MAX);

/** How many of `items` fit `width`, leaving room for "+N" when some do not. */
function fitChips(items: string[], width: number, reserve = 0): number {
  if (width <= 0) return items.length;
  let used = reserve;
  let n = 0;
  for (const it of items) {
    const w = chipWidth(it) + (n ? CHIP_GAP : 0);
    // The last one may use the pill's reserve: nothing is hidden behind it.
    const avail = width - (n === items.length - 1 ? 0 : OVERFLOW_PILL);
    if (used + w > avail) break;
    used += w;
    n++;
  }
  return Math.max(1, n);
}

/** A flat list of matchers in a table cell: as many as fit the budget, the rest
 *  behind a "+N" that opens the full list. What a system row shows — it has one
 *  kind of matcher, so it needs no per-kind headings. */
function ChipList({ items, budget }: { items: string[]; budget: number }) {
  const shown = items.slice(0, budget);
  const rest = items.length - shown.length;
  return (
    <>
      {shown.map((c) => (
        <Tag key={c}>{c}</Tag>
      ))}
      {rest > 0 && (
        <Popover
          trigger="click"
          content={
            <Space size={[6, 6]} wrap style={{ maxWidth: 320 }}>
              {items.map((c) => (
                <Tag key={c} style={{ margin: 0 }}>
                  {c}
                </Tag>
              ))}
            </Space>
          }
        >
          {/* Click-only, and it must not reach the draggable row underneath. */}
          <Tag style={{ cursor: 'pointer', flexShrink: 0 }} onClick={(e) => e.stopPropagation()}>
            +{rest}
          </Tag>
        </Popover>
      )}
    </>
  );
}

export function RoutingRulesField({
  value,
  onChange,
}: {
  value?: RoutingRule[];
  onChange?: (v: RoutingRule[]) => void;
}) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  const { message } = App.useApp();
  const qc = useQueryClient();
  // Phone layout: collapse each rule's condition chips into one count-pill so
  // the name + a tappable conditions affordance both fit on a narrow row.
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.md;
  // The conditions column reports its own width, and the chips are laid out to
  // it (see `fitChips`). A flat budget was written for a row capped at 780px;
  // on a wide monitor it left the widest column mostly empty with the rest of
  // the rule behind a pill nobody clicks, and on a narrow one it squeezed every
  // chip into an ellipsis.
  const condsRef = useRef<HTMLSpanElement>(null);
  const [condsWidth, setCondsWidth] = useState(0);
  // The chips follow the column's width and the column's width follows the
  // chips (the table sizes columns to content), so the two settle over a few
  // passes, starting from every chip shown. Measured after each render and
  // before the paint, those passes all land inside one frame. Left to the
  // ResizeObserver, they went one per frame and each was drawn: on load the
  // table showed up wide, scrolling and cut off, then shrank into place.
  //
  // A hidden page measures 0, which would read as "no width known" and bring
  // every chip back: the page then came back from another one wide and cut
  // off. So the width is kept while hidden and measured again as it shows.
  const shown = usePageShown();
  const passes = useRef(0);
  useLayoutEffect(() => {
    const w = condsRef.current?.getBoundingClientRect().width ?? 0;
    // Narrowing only ever narrows it further; the cap is there in case a
    // layout ever swings back and forth instead.
    if (!shown || w === 0 || Math.abs(w - condsWidth) < 1 || passes.current >= 8) {
      passes.current = 0;
      return;
    }
    passes.current += 1;
    setCondsWidth(w);
  }, [condsWidth, value, isMobile, shown]);
  // Later changes of the room it has: the window, the sidebar.
  useEffect(() => {
    const el = condsRef.current;
    if (!el) return undefined;
    const ro = new ResizeObserver(() => {
      const w = el.getBoundingClientRect().width;
      if (w > 0) setCondsWidth(w);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const rules = value ?? [];
  // The server whose rules these are: its outbounds, inbounds and users are
  // what the pickers offer, and a WARP tunnel added here is added there.
  const scope = useApiScope();
  // Enabled custom outbound tags become additional rule targets — the backend's
  // `valid_rule_targets` does the same (reserved ∪ enabled outbound tags). A
  // disabled or deleted outbound drops out of the picker; a rule still pointing
  // at it keeps the raw tag (shown, but no longer offered).
  const { data: customOutbounds = [] } = useQuery<CustomOutbound[]>({
    queryKey: scope.key('outbounds'),
    queryFn: async () => (await apiClient.get<CustomOutbound[]>(`${scope.base}/outbounds`)).data,
  });
  // Register a Cloudflare WARP tunnel and put it in the outbound list. The
  // panel only does the part the operator cannot — generate the keys and talk
  // to Cloudflare; saving goes through the ordinary whole-list PUT, so the
  // tunnel is validated and applied exactly like a hand-written outbound.
  const [warpOpen, setWarpOpen] = useState(false);
  // Bumped on every opening so the sheet is a fresh component: `destroyOnHidden`
  // clears the dialog's DOM but not the state of the component around it, and a
  // second tunnel must not arrive pre-loaded with the first one's services.
  const [warpKey, setWarpKey] = useState(0);
  const [warpBusy, setWarpBusy] = useState(false);
  /** Register, save the outbound, and — for the services ticked in the sheet —
   *  add one rule that sends them into the new tunnel. */
  const addWarp = async (license: string, services: string[], tunnel: WarpChoice) => {
    setWarpBusy(true);
    try {
      const request: WarpRequest = {
        license,
        tunnel: tunnel === 'wireguard' ? 'wireguard' : 'masque',
        http2: tunnel === 'masque-h2',
      };
      const { data: warp } = await apiClient.post<CustomOutbound>(
        `${scope.base}/outbounds/warp`,
        request,
      );
      const { data: current } = await apiClient.get<CustomOutbound[]>(`${scope.base}/outbounds`);
      await apiClient.put(`${scope.base}/outbounds`, [...current, warp]);
      await qc.invalidateQueries({ queryKey: scope.key('outbounds') });
      if (services.length > 0) {
        // One rule, not one per service: they all go to the same place, and a
        // rule per service would bury the list under a click. Splitting it
        // later is a chip away; merging six rules back is not.
        const rule: RoutingRule = {
          ...EMPTY_RULE,
          id: uuid(),
          name: t('settings.warpRuleName', { tag: warp.tag }),
          domain: services,
          outbound_tag: warp.tag,
        };
        apply([...rules, rule], [...order, rule.id]);
      }
      setWarpOpen(false);
      message.success(
        services.length > 0
          ? t('settings.warpAddedWithRule', { tag: warp.tag })
          : t('settings.warpAdded', { tag: warp.tag }),
      );
    } catch (e) {
      message.error(apiErrorMessage(e) ?? t('settings.warpFailed'));
    } finally {
      setWarpBusy(false);
    }
  };

  const customTags = useMemo(
    () => customOutbounds.filter((o) => o.enabled).map((o) => o.tag),
    [customOutbounds],
  );
  // Inbound tags + client emails to pre-fill the matcher pickers — the operator
  // usually wants to choose an existing one, not retype it. The Selects stay
  // mode="tags" so free entry (geo / advanced) still works.
  const { data: inbounds = [] } = useQuery<Inbound[]>({
    queryKey: scope.key('inbounds'),
    queryFn: async () => (await apiClient.get<Inbound[]>(`${scope.base}/inbounds`)).data,
  });
  const { data: clients = [] } = useQuery<Client[]>({
    queryKey: scope.key('clients-global', null),
    queryFn: async () => (await apiClient.get<Client[]>(`${scope.base}/clients`)).data,
  });
  const inboundTagOptions = useMemo(
    () => inbounds.map((i) => ({ value: i.tag, label: i.tag })),
    [inbounds],
  );
  const userEmailOptions = useMemo(
    () =>
      Array.from(new Set(clients.map((c) => c.email))).map((e) => ({ value: e, label: e })),
    [clients],
  );
  // VLESS Reverse Proxy portal tags: a client's reverse_tag becomes a routing
  // target on this (portal) server once a bridge dials in — offer it alongside
  // the custom outbounds so the operator can route traffic down the tunnel.
  const reverseTags = useMemo(
    () =>
      Array.from(
        new Set(clients.map((c) => c.reverse_tag?.trim()).filter((tag): tag is string => !!tag)),
      ),
    [clients],
  );
  // A live reverse-tunnel target (e.g. the wizard's `portal → <tag>` rule) is a
  // real destination — colour it distinctly so it doesn't read as an orphaned
  // (gray) tag pointing at a deleted outbound.
  const colorOf = (tag: string): string =>
    reverseTags.includes(tag)
      ? 'purple'
      : customTags.includes(tag)
        ? 'geekblue'
        : targetColor(tag);
  // Read the sibling "Basic connections" fields so the built-in rules they
  // generate can be shown read-only above the custom ones — the list then
  // reflects the real first-match-wins order (api → blocks → ipv4 → custom →
  // direct), matching build_bootstrap_config on the backend.
  const parentForm = Form.useFormInstance();
  const sysBittorrent = Form.useWatch('xray_block_bittorrent', parentForm) as boolean | undefined;
  const sysBlockedIps = (Form.useWatch('xray_blocked_ips', parentForm) as string[] | undefined) ?? [];
  const sysBlockedDomains =
    (Form.useWatch('xray_blocked_domains', parentForm) as string[] | undefined) ?? [];
  const sysIpv4 = (Form.useWatch('xray_ipv4_domains', parentForm) as string[] | undefined) ?? [];
  const sysDirectIps = (Form.useWatch('xray_direct_ips', parentForm) as string[] | undefined) ?? [];
  const sysDirectDomains =
    (Form.useWatch('xray_direct_domains', parentForm) as string[] | undefined) ?? [];
  // Full evaluation order as a list of tokens (system keys + custom rule ids).
  const ruleOrder = (Form.useWatch('xray_rule_order', parentForm) as string[] | undefined) ?? [];
  // `direct-ipv4` is a grown-on-demand built-in. Don't offer it as a target
  // before it exists — a rule can't route to an outbound the config won't
  // emit yet; listing an IPv4 domain is the way to bring it into being.
  const ipv4Live = needsIpv4(sysIpv4, rules);
  const targetOptions = useMemo(
    () => [
      ...TARGETS.filter((tg) => tg.value !== 'direct-ipv4' || ipv4Live).map((tg) => ({
        value: tg.value,
        label: tg.value,
      })),
      ...customTags.map((tag) => ({ value: tag, label: tag })),
      ...reverseTags.map((tag) => ({ value: tag, label: t('reverse.tunnelTargetLabel', { tag }) })),
    ],
    [customTags, reverseTags, ipv4Live, t],
  );
  const [modalOpen, setModalOpen] = useState(false);
  const [editId, setEditId] = useState<string | null>(null);
  // Native drag-reorder for the custom rows (no dnd dependency). The source
  // index lives in a ref so `onDrop` reads the current value regardless of
  // React's render timing; the state mirrors it only to drive the visuals.
  const dragIndexRef = useRef<number | null>(null);
  const [dragIndex, setDragIndex] = useState<number | null>(null);
  const [overIndex, setOverIndex] = useState<number | null>(null);

  // ---- ordering model ----
  // System rows are derived live from "Basic connections"; custom rows live in
  // `value`. The full evaluation order is a list of tokens (system keys +
  // custom ids) on `xray_rule_order`. The block rows are reorderable; the api
  // row is not, and the backend hoists it to the front regardless of what gets
  // saved (`ordered_rule_tokens`) — a rule above it could capture the panel's
  // own control traffic and cut the channel needed to undo that.
  //
  // The table below is keyed by `SystemToken`, the union ts-rs generates from
  // the backend's own enum (xray/config_gen.rs). That is what keeps the two
  // sides together: add a token there and this file stops compiling until the
  // row it needs is written, and `isSystemToken` below reads its membership
  // off the same table rather than a second hand-written list.
  // `items` is what the row actually matches on. It is shown in the conditions
  // column as chips, the same way a custom rule shows its own — the row used to
  // say "set in the block above", which is true and tells the operator nothing
  // about what is in there. The two rows with no list of their own (the control
  // channel, and BitTorrent, which matches a protocol) keep a short descriptor.
  const sysInfo: Record<SystemToken, { label: string; target: string; items: string[] }> = {
    api: { label: t('settings.rulesSysApi'), target: 'api', items: ['inbound: api'] },
    bittorrent: { label: 'BitTorrent', target: 'blocked', items: ['protocol: bittorrent'] },
    blocked_domains: {
      label: t('settings.xrayBlockedDomains'),
      target: 'blocked',
      items: sysBlockedDomains,
    },
    blocked_ips: {
      label: t('settings.xrayBlockedIps'),
      target: 'blocked',
      items: sysBlockedIps,
    },
    ipv4: { label: t('settings.xrayIpv4Domains'), target: 'direct-ipv4', items: sysIpv4 },
    direct_domains: {
      label: t('settings.xrayDirectDomains'),
      target: 'direct',
      items: sysDirectDomains,
    },
    direct_ips: {
      label: t('settings.xrayDirectIps'),
      target: 'direct',
      items: sysDirectIps,
    },
  };
  // A token in the evaluation order is either a system row or a custom rule id;
  // this is what tells them apart, and it narrows the type so `sysInfo[tok]` is
  // a lookup the compiler can check rather than an index into `any`.
  const isSystemToken = (tok: string): tok is SystemToken => tok in sysInfo;
  const activeSys = activeSystemTokens({
    xray_block_bittorrent: sysBittorrent,
    xray_blocked_domains: sysBlockedDomains,
    xray_blocked_ips: sysBlockedIps,
    xray_direct_domains: sysDirectDomains,
    xray_direct_ips: sysDirectIps,
    xray_ipv4_domains: sysIpv4,
  });

  const customById = new Map(rules.map((r) => [r.id, r] as const));

  // The saved order reconciled against what exists now, exactly as the backend
  // emits it (`ordered_rule_tokens`): first occurrence wins, new built-in rows
  // join the built-in block, new custom rows go last, the api pin leads. The
  // Rules page runs the same derivation to tell a real change from a rule
  // moved away and back.
  const order = deriveRuleOrder(
    ruleOrder,
    rules.map((r) => r.id),
    activeSys,
  );

  // Persist the custom-rule set, marking the form dirty (setFieldsValue alone
  // won't fire onValuesChange, so bounce the bound value through onChange every
  // time).
  //
  // The order is written ONLY when the caller actually reordered something.
  // `order` above is the DERIVED list — it carries the system tokens (api,
  // bittorrent, ipv4) that the stored `xray_rule_order` may not — so writing it
  // on every interaction left the form permanently dirty: flipping a rule's
  // switch rewrote the order field, and flipping it back restored `enabled` but
  // never the field, so the unsaved-changes bar could not be cleared without a
  // save or a discard.
  const apply = (nextRules: RoutingRule[], nextOrder?: string[]) => {
    if (nextOrder) parentForm.setFieldsValue({ xray_rule_order: nextOrder });
    onChange?.(nextRules);
  };
  const moveToken = (from: number, to: number) => {
    if (from === to || from < 0 || to < 0 || from >= order.length || to >= order.length) return;
    const next = order.slice();
    const [moved] = next.splice(from, 1);
    next.splice(to, 0, moved);
    apply(rules.slice(), next);
  };
  // Flipping a switch is not a reorder — leave the order field alone.
  const toggleId = (id: string) =>
    apply(rules.map((r) => (r.id === id ? { ...r, enabled: !r.enabled } : r)));
  const deleteId = (id: string) =>
    apply(
      rules.filter((r) => r.id !== id),
      order.filter((tok) => tok !== id),
    );
  const openAdd = () => {
    setEditId(null);
    setModalOpen(true);
  };
  const openEditId = (id: string) => {
    setEditId(id);
    setModalOpen(true);
  };
  const handleSave = (rule: RoutingRule) => {
    if (customById.has(rule.id)) {
      // Editing a rule in place leaves the evaluation order untouched.
      apply(rules.map((r) => (r.id === rule.id ? rule : r)));
    } else {
      // A new rule genuinely extends the order, so it has to be written.
      apply([...rules, rule], [...order, rule.id]);
    }
    setModalOpen(false);
  };

  // Shared native-DnD handlers, keyed by the row's index in `order`.
  const rowDnd = (i: number) => ({
    draggable: true,
    onDragStart: (e: DragEvent) => {
      dragIndexRef.current = i;
      setDragIndex(i);
      e.dataTransfer.effectAllowed = 'move';
      e.dataTransfer.setData('text/plain', String(i));
    },
    onDragOver: (e: DragEvent) => {
      e.preventDefault();
      e.dataTransfer.dropEffect = 'move';
      if (overIndex !== i) setOverIndex(i);
    },
    onDrop: (e: DragEvent) => {
      e.preventDefault();
      const from = dragIndexRef.current;
      if (from !== null) moveToken(from, i);
      dragIndexRef.current = null;
      setDragIndex(null);
      setOverIndex(null);
    },
    onDragEnd: () => {
      dragIndexRef.current = null;
      setDragIndex(null);
      setOverIndex(null);
    },
  });

  // The list IS the evaluation order — rules are tried top to bottom and the
  // first match wins. The numbered column says so, and it is the same column
  // you grab to change that order, exactly as in the resolver table: a spine
  // with its own handle column beside it spent two columns of chrome before a
  // row said anything at all.
  //
  // Kind label before each group of condition chips. Quiet and small: it is
  // there to be read when the eye stops on a rule, not to compete with the
  // values themselves.
  const condLabelStyle: CSSProperties = {
    fontSize: 10,
    textTransform: 'uppercase',
    letterSpacing: '0.04em',
    color: token.colorTextQuaternary,
    whiteSpace: 'nowrap',
    flexShrink: 0,
  };
  /** A rule's conditions, fitted to the width the column actually got.
   *
   *  Fill the row group by group until the column runs out; the remainder
   *  collapses into one "+N" pill. Splitting a group across the boundary would
   *  leave a labelled kind showing only some of its values with no sign the
   *  rest exist, so a group is taken whole or deferred whole — and a group's
   *  kind label is part of what it costs. */
  const renderConds = (rule: RoutingRule) => {
    const groups = summarizeGroups(rule);
    const total = condCount(groups);
    if (total === 0) {
      return (
        <span style={{ fontSize: 11.5, color: token.colorTextTertiary }}>
          {t('settings.rulesMatchAll')}
        </span>
      );
    }
    // Phone: inline chips never fit beside the name, so every condition
    // collapses into one count-pill with the full list behind it.
    if (isMobile) {
      return (
        <Popover trigger="click" content={<GroupList groups={groups} t={t} />}>
          <Tag style={{ cursor: 'pointer', margin: 0, flexShrink: 0 }}>
            <FilterOutlined style={{ marginInlineEnd: 4 }} />
            {total}
          </Tag>
        </Popover>
      );
    }
    const shownGroups: CondGroup[] = [];
    let used = 0;
    for (const g of groups) {
      const cost =
        t(g.key).length * CHIP_CHAR +
        CHIP_GAP * 2 +
        g.items.reduce((sum, c) => sum + chipWidth(c) + CHIP_GAP, 0);
      const avail = condsWidth - (g === groups[groups.length - 1] ? 0 : OVERFLOW_PILL);
      if (condsWidth > 0 && used + cost > avail) break;
      shownGroups.push(g);
      used += cost;
    }
    // Never collapse to a bare "+N": a row that shows only a count says nothing
    // about the rule it belongs to. When even the first group is too wide, it
    // comes along cut to the chips that fit whole — the pill counts what was
    // left out, so a part-shown group still says there is more.
    if (shownGroups.length === 0) {
      const [first] = groups;
      const room = condsWidth - t(first.key).length * CHIP_CHAR - CHIP_GAP * 2 - OVERFLOW_PILL;
      shownGroups.push({ ...first, items: first.items.slice(0, fitChips(first.items, room)) });
    }
    const rest = total - condCount(shownGroups);
    // What the pill stands for: every chip not in the row. `shownGroups` is a
    // prefix of `groups`, and its first entry may be cut short — the cut-off
    // part of that group belongs in the list too, or a rule with one long kind
    // (seven domains, say) opens an empty "+5".
    const hiddenGroups = groups
      .map((g, i) => ({ ...g, items: g.items.slice(shownGroups[i]?.items.length ?? 0) }))
      .filter((g) => g.items.length > 0);
    return (
      <div className="app-rt-conds">
        {shownGroups.map((g) => (
          <span
            key={g.key}
            style={{ display: 'flex', alignItems: 'center', gap: 5, minWidth: 0 }}
          >
            <span style={condLabelStyle}>{t(g.key)}</span>
            {g.items.map((c) => (
              <Tag
                key={c}
                style={{
                  margin: 0,
                  maxWidth: 180,
                  minWidth: 0,
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
              >
                {c}
              </Tag>
            ))}
          </span>
        ))}
        {rest > 0 && (
          <Popover trigger="click" content={<GroupList groups={hiddenGroups} t={t} />}>
            {/* Click-only, and it must not reach the draggable row underneath. */}
            <Tag
              style={{ cursor: 'pointer', margin: 0, flexShrink: 0 }}
              onClick={(e) => e.stopPropagation()}
            >
              +{rest}
            </Tag>
          </Popover>
        )}
      </div>
    );
  };

  /** The row's own up/down buttons. Drag does the same on a desktop, but a
   *  phone has no drag, so the arrows are the one way to reorder there. */
  const moveButtons = (i: number) => (
    <>
      <Button
        type="text"
        size="small"
        icon={<ArrowUpOutlined />}
        title={t('settings.rulesMoveUp')}
        // Not across the api pin: the backend hoists it back to the front, so
        // the move would only desync this list from what xray evaluates.
        disabled={i === 0 || order[i - 1] === 'api'}
        onClick={() => moveToken(i, i - 1)}
      />
      <Button
        type="text"
        size="small"
        icon={<ArrowDownOutlined />}
        title={t('settings.rulesMoveDown')}
        disabled={i === order.length - 1}
        onClick={() => moveToken(i, i + 1)}
      />
    </>
  );

  /** One line of the evaluation order. The two kinds are read-only in
   *  different ways — a system row is edited in the settings tab that produces
   *  it, the tail matches whatever reached it — so they carry their own shape
   *  rather than being a rule with fields blanked out. */
  type Row =
    | { key: string; kind: 'sys'; tok: SystemToken; i: number }
    | { key: string; kind: 'rule'; rule: RoutingRule; i: number }
    | { key: string; kind: 'tail' };

  const rows: Row[] = [
    ...order.flatMap((tok, i): Row[] => {
      if (isSystemToken(tok)) return [{ key: tok, kind: 'sys', tok, i }];
      const rule = customById.get(tok);
      return rule ? [{ key: rule.id, kind: 'rule', rule, i }] : [];
    }),
    { key: '__tail', kind: 'tail' },
  ];

  /** The api row is pinned (the backend hoists it to the front regardless, so
   *  offering the gesture would only mislead) and the tail has nowhere to go. */
  const draggable = (r: Row) => r.kind === 'rule' || (r.kind === 'sys' && r.tok !== 'api');

  const toolbarSlot = useToolbarSlot();
  const actions = (
    <>
      {/* A rule needs somewhere to send traffic, and this is the one exit a
          server can grow without owning a second server — so it is offered
          here, beside the rules, rather than only on the outbounds page. */}
      <Tooltip title={t('settings.warpHint')}>
        <Button
          icon={<CloudOutlined />}
          onClick={() => {
            setWarpKey((k) => k + 1);
            setWarpOpen(true);
          }}
        >
          {t('settings.warpAdd')}
        </Button>
      </Tooltip>
      <Button type="primary" icon={<PlusOutlined />} onClick={openAdd}>
        {t('settings.rulesAdd')}
      </Button>
    </>
  );

  return (
    <section className="app-rt-section">
      {/* Actions only, right-aligned, the way the other list pages open.
          A line saying the rules are read top to bottom and the first match
          wins used to sit at the left of it — which the table already says
          twice: the "№" column IS the evaluation order, and the last row is
          "everything that did not match".
          Beside the server switch when it is up: as a row of their own under
          it, the switch sat alone on a line with the whole width to spare. */}
      {toolbarSlot ? (
        createPortal(actions, toolbarSlot)
      ) : (
        <div className="app-rt-toolbar">{actions}</div>
      )}

      <Table<Row>
        rowKey="key"
        dataSource={rows}
        pagination={false}
        scroll={{ x: 'max-content' }}
        size={isMobile ? 'small' : 'middle'}
        // Native DnD rides on the row element itself; antd spreads whatever
        // `onRow` returns onto the `<tr>`.
        onRow={(r) => ({
          ...(draggable(r) && r.kind !== 'tail' ? rowDnd(r.i) : {}),
          className: [
            draggable(r) ? 'app-rt-row' : '',
            r.kind === 'rule' && !r.rule.enabled ? 'is-off' : '',
            r.kind !== 'tail' && dragIndex === r.i ? 'is-drag' : '',
            r.kind !== 'tail' && overIndex === r.i && dragIndex !== null && dragIndex !== r.i
              ? 'is-over'
              : '',
          ]
            .filter(Boolean)
            .join(' '),
        })}
        columns={[
          {
            // First, as on the inbound and outbound lists. A system row and the
            // tail are always on — they are switched by what produces them —
            // so they show the same locked switch a built-in outbound does.
            title: '',
            key: 'enabled',
            width: 60,
            render: (_, r) =>
              r.kind === 'rule' ? (
                <Switch
                  size="small"
                  checked={r.rule.enabled}
                  onChange={() => toggleId(r.rule.id)}
                />
              ) : (
                <Switch size="small" checked disabled />
              ),
          },
          {
            title: '№',
            key: 'ord',
            width: 56,
            render: (_, r) =>
              r.kind === 'tail' ? null : (
                <span className="app-rt-num">
                  <span className="app-rt-ord">{r.i + 1}</span>
                  {draggable(r) && (
                    <HolderOutlined className="app-rt-grip" aria-hidden="true" />
                  )}
                </span>
              ),
          },
          {
            title: t('settings.rulesColRule'),
            key: 'name',
            // Name in bold, and a "built-in" chip on the rows the panel makes
            // itself — the way the outbound list marks `direct` and `blocked`.
            render: (_, r) => {
              if (r.kind === 'rule') {
                return r.rule.name ? (
                  <Typography.Text strong>{r.rule.name}</Typography.Text>
                ) : (
                  <Typography.Text type="secondary">{t('settings.rulesUnnamed')}</Typography.Text>
                );
              }
              return (
                <Space size={6}>
                  <Typography.Text strong>
                    {r.kind === 'tail' ? t('settings.rulesDefaultLabel') : sysInfo[r.tok].label}
                  </Typography.Text>
                  <Tag color="default">{t('settings.rulesBuiltin')}</Tag>
                </Space>
              );
            },
          },
          {
            // The column measures itself here, once, for every row below it —
            // the chip budget is written to the width the column actually got.
            title: (
              <span ref={condsRef} style={{ display: 'block' }}>
                {t('settings.rulesColConditions')}
              </span>
            ),
            key: 'conds',
            render: (_, r) => {
              if (r.kind === 'tail') {
                return <span className="app-rt-muted">{t('settings.rulesDefaultConds')}</span>;
              }
              if (r.kind === 'sys') {
                const info = sysInfo[r.tok];
                return info.items.length === 0 ? (
                  <span className="app-rt-muted">{t('settings.rulesSysEmpty')}</span>
                ) : (
                  <div className="app-rt-conds">
                    <ChipList
                      items={info.items}
                      budget={isMobile ? 1 : fitChips(info.items, condsWidth)}
                    />
                  </div>
                );
              }
              return renderConds(r.rule);
            },
          },
          {
            title: t('settings.rulesColTarget'),
            key: 'target',
            render: (_, r) => {
              const tag =
                r.kind === 'tail' ? 'direct' : r.kind === 'sys' ? sysInfo[r.tok].target : r.rule.outbound_tag;
              return (
                <Tag color={colorOf(tag)} style={{ margin: 0 }}>
                  {tag}
                </Tag>
              );
            },
          },
          {
            title: t('settings.rulesColActions'),
            key: 'actions',
            width: 150,
            align: 'right',
            // A system row is edited in the settings that produce it, so it
            // only moves; the api row and the tail do not even do that.
            render: (_, r) => {
              if (r.kind === 'tail' || !draggable(r)) return null;
              if (r.kind === 'sys') return <Space size={4}>{moveButtons(r.i)}</Space>;
              return (
                <Space size={4}>
                  {moveButtons(r.i)}
                  <Button
                    type="text"
                    size="small"
                    icon={<EditOutlined />}
                    title={t('settings.rulesEdit')}
                    onClick={() => openEditId(r.rule.id)}
                  />
                  {/* Asked like a delete on the other lists, even though it is
                      only an unsaved edit until the dirty bar is saved. */}
                  <Popconfirm
                    title={t('settings.rulesDeleteConfirm')}
                    okType="danger"
                    okText={t('common.delete')}
                    cancelText={t('common.cancel')}
                    onConfirm={() => deleteId(r.rule.id)}
                  >
                    <Button
                      type="text"
                      danger
                      size="small"
                      icon={<DeleteOutlined />}
                      title={t('settings.rulesDelete')}
                    />
                  </Popconfirm>
                </Space>
              );
            },
          },
        ]}
      />

      <WarpModal
        key={warpKey}
        open={warpOpen}
        busy={warpBusy}
        onCancel={() => setWarpOpen(false)}
        onCreate={addWarp}
      />

      <RuleModal
        open={modalOpen}
        initial={editId ? (customById.get(editId) ?? null) : null}
        targetOptions={targetOptions}
        inboundTagOptions={inboundTagOptions}
        userEmailOptions={userEmailOptions}
        onCancel={() => setModalOpen(false)}
        onSave={handleSave}
      />
    </section>
  );
}

/** What a WARP tunnel is usually built for: services that answer a datacentre
 *  address with a block page, or not at all. Drawn from the panel's own geosite
 *  presets, so every token here is one the bundled `geosite.dat` carries. */
const WARP_SERVICES = [
  'geosite:openai',
  'geosite:spotify',
  'geosite:netflix',
  'geosite:youtube',
  'geosite:google',
  'geosite:tiktok',
  'geosite:twitter',
  'geosite:telegram',
  'geosite:apple',
  'geosite:microsoft',
].map((value) => ({
  value,
  label: GEOSITE_PRESETS.find((p) => p.value === value)?.label ?? value,
}));

/** How the tunnel reaches Cloudflare. WireGuard is what every WARP client
 *  speaks; MASQUE is HTTPS to Cloudflare's edge, over HTTP/3 or, where UDP is
 *  throttled or dropped, HTTP/2 over TCP. */
type WarpChoice = 'wireguard' | 'masque-h3' | 'masque-h2';

const WARP_TUNNEL_OPTIONS: { value: WarpChoice; label: string }[] = [
  { value: 'wireguard', label: 'WireGuard' },
  { value: 'masque-h3', label: 'MASQUE H3' },
  { value: 'masque-h2', label: 'MASQUE H2' },
];

/** The sheet the WARP button opens: the services to point at the tunnel, how
 *  it connects, and an optional WARP+ key. All optional — the plain path is
 *  "press create, get a tunnel".
 *
 *  Two rows of the panel's own field grid, the services first: that is what the
 *  sheet is opened for, while the key is a thing few operators have. The
 *  explanations live in tooltips on the names rather than in paragraphs under
 *  the fields, the way the routing tab reads. */
function WarpModal({
  open,
  busy,
  onCancel,
  onCreate,
}: {
  open: boolean;
  busy: boolean;
  onCancel: () => void;
  onCreate: (license: string, services: string[], tunnel: WarpChoice) => void;
}) {
  const { t } = useTranslation();
  const [license, setLicense] = useState('');
  const [services, setServices] = useState<string[]>([]);
  const [tunnel, setTunnel] = useState<WarpChoice>('wireguard');
  return (
    <Modal
      open={open}
      title={t('settings.warpTitle')}
      okText={t('settings.warpCreate')}
      cancelText={t('common.cancel')}
      confirmLoading={busy}
      onOk={() => onCreate(license.trim(), services, tunnel)}
      onCancel={onCancel}
      destroyOnHidden
      width={520}
    >
      <div className="app-warp-rows">
        <label className="app-warp-row">
          <Tooltip title={t('settings.warpServicesHint')}>
            <span className="app-warp-label">{t('settings.warpServices')}</span>
          </Tooltip>
          {/* `tags`, not a fixed list: the presets are the common answers, and
              anything the routing lists accept — a geosite category, a bare
              domain — belongs here too. */}
          <Select
            mode="tags"
            value={services}
            onChange={setServices}
            options={WARP_SERVICES}
            tokenSeparators={[',', ' ']}
            placeholder={t('settings.warpServicesPlaceholder')}
            showSearch={{ optionFilterProp: 'label' }}
          />
        </label>

        <div className="app-warp-row">
          <Tooltip title={t('settings.warpTunnelHint')}>
            <span className="app-warp-label">{t('settings.warpTunnel')}</span>
          </Tooltip>
          <Segmented<WarpChoice>
            block
            value={tunnel}
            onChange={setTunnel}
            options={WARP_TUNNEL_OPTIONS}
          />
        </div>

        <label className="app-warp-row">
          <Tooltip title={t('settings.warpLicenseHint')}>
            <span className="app-warp-label">{t('settings.warpLicense')}</span>
          </Tooltip>
          <Input
            value={license}
            onChange={(e) => setLicense(e.target.value)}
            placeholder={t('settings.warpLicensePlaceholder')}
            autoComplete="off"
            spellCheck={false}
            allowClear
          />
        </label>
      </div>
    </Modal>
  );
}

function RuleModal({
  open,
  initial,
  targetOptions,
  inboundTagOptions,
  userEmailOptions,
  onCancel,
  onSave,
}: {
  open: boolean;
  initial: RoutingRule | null;
  targetOptions: { value: string; label: string }[];
  inboundTagOptions: { value: string; label: string }[];
  userEmailOptions: { value: string; label: string }[];
  onCancel: () => void;
  onSave: (rule: RoutingRule) => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const { token } = theme.useToken();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.md;
  const [form] = Form.useForm<RuleFormValues>();

  const submit = () => {
    // Read the FULL form state, not just the fields antd passes to onFinish.
    // The "advanced conditions" (source IP/port, inbound tag, user) live in a
    // lazily-mounted <Section> (an antd Collapse) whose children aren't rendered
    // until it's first expanded. onFinish only reports mounted fields, so a rule
    // whose only conditions sit in that still-collapsed section would otherwise
    // validate as "no condition" and drop those values on save. getFieldsValue
    // (true) returns every stored value, mounted or not.
    const v = form.getFieldsValue(true) as RuleFormValues;
    if (!hasCondition(v)) {
      message.warning(t('settings.rulesNeedCondition'));
      return;
    }
    const base = initial ?? EMPTY_RULE;
    onSave({
      ...base,
      id: base.id || uuid(),
      enabled: initial?.enabled ?? true,
      name: (v.name ?? '').trim(),
      domain: v.domain ?? [],
      ip: v.ip ?? [],
      port: (v.port ?? '').trim(),
      source_ip: v.source_ip ?? [],
      source_port: (v.source_port ?? '').trim(),
      network: v.network ?? [],
      protocol: v.protocol ?? [],
      inbound_tag: v.inbound_tag ?? [],
      user: v.user ?? [],
      local_os: v.local_os ?? [],
      outbound_tag: v.outbound_tag,
    });
  };

  return (
    <Modal
      open={open}
      title={initial ? t('settings.ruleEditTitle') : t('settings.ruleAddTitle')}
      okText={t('settings.save')}
      cancelText={t('common.cancel')}
      width={isMobile ? '100%' : 540}
      style={isMobile ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 } : undefined}
      styles={{
        body: {
          scrollbarGutter: 'stable',
          paddingInline: 12,
          paddingBlock: 4,
          ...(isMobile ? { maxHeight: 'calc(100dvh - 160px)', overflowY: 'auto' } : {}),
        },
      }}
      onCancel={onCancel}
      onOk={() => form.submit()}
      afterOpenChange={(o) => {
        if (o) {
          form.resetFields();
          form.setFieldsValue({
            name: initial?.name ?? '',
            outbound_tag: initial?.outbound_tag ?? 'blocked',
            domain: initial?.domain ?? [],
            ip: initial?.ip ?? [],
            port: initial?.port ?? '',
            network: initial?.network ?? [],
            protocol: initial?.protocol ?? [],
            source_ip: initial?.source_ip ?? [],
            source_port: initial?.source_port ?? '',
            inbound_tag: initial?.inbound_tag ?? [],
            user: initial?.user ?? [],
            local_os: initial?.local_os ?? [],
          });
        }
      }}
      destroyOnHidden
    >
      <Form
        className="app-form-rows"
        form={form}
        layout="vertical"
        autoComplete="off"
        onFinish={submit}
      >
        <Form.Item name="name" label={t('settings.ruleName')}>
          <Input placeholder={t('settings.ruleNamePlaceholder')} maxLength={60} />
        </Form.Item>
        <Form.Item
          name="outbound_tag"
          label={t('settings.ruleTarget')}
          rules={[{ required: true, message: t('settings.ruleTargetRequired') }]}
        >
          <Select options={targetOptions} />
        </Form.Item>
        {/* The placeholder shows the syntax only until the first chip lands,
            so the spellings live in a tooltip that stays reachable. */}
        <Form.Item
          name="domain"
          label={t('settings.ruleDomain')}
          tooltip={t('settings.ruleDomainHint')}
        >
          <Select
            mode="tags"
            options={GEOSITE_PRESETS}
            optionLabelProp="value"
            showSearch={{ filterOption: (input, option) => presetFilter(input, option?.value, option?.label) }}
            tokenSeparators={[',', ' ']}
            placeholder="geosite:netflix, full:example.com"
          />
        </Form.Item>
        <Form.Item name="ip" label={t('settings.ruleIp')} tooltip={t('settings.ruleIpHint')}>
          <Select
            mode="tags"
            options={GEOIP_PRESETS}
            optionLabelProp="value"
            showSearch={{ filterOption: (input, option) => presetFilter(input, option?.value, option?.label) }}
            tokenSeparators={[',', ' ']}
            placeholder="geoip:ru, 10.0.0.0/8"
          />
        </Form.Item>
        <Form.Item name="port" label={t('settings.rulePort')}>
          <Input placeholder="443, 1024-65535" />
        </Form.Item>
        <Form.Item name="network" label={t('settings.ruleNetwork')}>
          <ChipGroup options={NETWORK_OPTIONS} />
        </Form.Item>
        <Form.Item name="protocol" label={t('settings.ruleProtocol')} style={{ marginBottom: 0 }}>
          <ChipGroup options={PROTOCOL_OPTIONS} />
        </Form.Item>

        <Section itemKey="adv" labelKey="settings.ruleAdvanced">
          <Form.Item name="source_ip" label={t('settings.ruleSourceIp')}>
            <Select
              mode="tags"
              options={GEOIP_PRESETS}
              optionLabelProp="value"
              showSearch={{ filterOption: (input, option) => presetFilter(input, option?.value, option?.label) }}
              tokenSeparators={[',', ' ']}
              placeholder="geoip:ru, 10.0.0.0/8"
            />
          </Form.Item>
          <Form.Item
            name="source_port"
            label={t('settings.ruleSourcePort')}
          >
            <Input placeholder="1024-65535" />
          </Form.Item>
          <Form.Item
            name="inbound_tag"
            label={t('settings.ruleInboundTag')}
          >
            <Select
              mode="tags"
              tokenSeparators={[',', ' ']}
              placeholder="inbound-tag"
              options={inboundTagOptions}
              showSearch={{ optionFilterProp: 'value' }}
            />
          </Form.Item>
          <Form.Item name="user" label={t('settings.ruleUser')}>
            <Select
              mode="tags"
              tokenSeparators={[',', ' ']}
              placeholder="user@email"
              options={userEmailOptions}
              showSearch={{ optionFilterProp: 'value' }}
            />
          </Form.Item>
          {/* Matches the OS the core itself runs on. One panel drives one core
              on one machine, so this either always matches or never does — it
              is here for a rule set carried between hosts. */}
          <Form.Item
            name="local_os"
            label={t('settings.ruleLocalOs')}
            tooltip={t('settings.ruleLocalOsHint')}
            style={{ marginBottom: 0 }}
          >
            <Select
              mode="tags"
              tokenSeparators={[',', ' ']}
              placeholder="linux"
              options={['linux', 'windows', 'darwin', 'freebsd', 'android'].map((v) => ({
                value: v,
                label: v,
              }))}
              showSearch={{ optionFilterProp: 'value' }}
            />
          </Form.Item>
        </Section>

        <Section itemKey="preview" labelKey="settings.rulePreview">
          <Form.Item noStyle shouldUpdate>
            {() => (
              <pre
                style={{
                  margin: 0,
                  padding: '10px 12px',
                  borderRadius: token.borderRadius,
                  background: token.colorFillTertiary,
                  color: token.colorTextSecondary,
                  fontFamily: 'var(--font-mono)',
                  fontSize: 12,
                  lineHeight: 1.6,
                  overflowX: 'auto',
                }}
              >
                {JSON.stringify(toXrayRule(form.getFieldsValue(true)), null, 2)}
              </pre>
            )}
          </Form.Item>
        </Section>
      </Form>
    </Modal>
  );
}
