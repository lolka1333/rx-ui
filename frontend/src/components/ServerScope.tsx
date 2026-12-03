/**
 * The server switch of the Outbounds, Rules and Xray settings pages: this panel
 * or one of its nodes, whose settings the page then reads and saves through the
 * node's API (see `@/api/scope`).
 *
 * `ServerScoped` wraps the page and remounts it on every switch. Nothing a
 * page holds may cross from one server to the other: an unsaved rule list
 * saved onto the wrong server is the mistake this guards against, and a fresh
 * mount is the one reset that cannot miss a piece of state.
 *
 * `ScopeToolbar` is where the page puts the switch: its first row, with the
 * page's own buttons on the right. Pages render it in every state, loading and
 * failed included, so a node that does not answer cannot take away the way
 * back to this server.
 *
 * The switch is one control at the row's start: grey text on this server, the
 * same control tinted and naming the node on a node. The servers are picked
 * from a list rather than shown side by side: a row of buttons stops fitting at
 * a handful of nodes. The Inbounds page's server filter is the same control
 * (`ServerSwitch`), there with every server at once as a choice too.
 */
import { Input, Popover, theme } from 'antd';
import {
  CloudServerOutlined,
  ClusterOutlined,
  DownOutlined,
  HomeOutlined,
  LoadingOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { useQuery } from '@tanstack/react-query';
import { Fragment, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { ApiScopeContext, scopeFor } from '@/api/scope';
import type { NodeState, NodeStatus, NodeView } from '@/api/types';
import { ALL_SERVERS, THIS_SERVER } from '@/stores/inboundsFilter';
import { useNav, type NavPage } from '@/stores/nav';
import { useServerScope, type ScopedPage } from '@/stores/serverScope';
import {
  ScopePageContext,
  ScopeSwitchedContext,
  SwitchContext,
  ToolbarSlotContext,
  usePointAt,
  type SwitchState,
} from './serverScopeHooks';

/** Where each scoped page sits in the sidebar. */
const NAV_PAGE: Record<ScopedPage, NavPage> = {
  outbounds: 'outbounds',
  rules: 'rules',
  xray: 'settings-xray',
};

export function ServerScoped({ page, children }: { page: ScopedPage; children: ReactNode }) {
  const shown = useNav((s) => s.current === NAV_PAGE[page]);
  const nodesQ = useQuery<NodeView[]>({
    queryKey: ['nodes'],
    queryFn: async () => (await apiClient.get<NodeView[]>('/nodes')).data,
    staleTime: 30_000,
    // Which nodes answer, for the switch: one back on its feet becomes a choice
    // again without a reload. As often as the Nodes page asks, and only with a
    // node to ask about.
    refetchInterval: (q) => (shown && (q.state.data?.length ?? 0) > 0 ? 10_000 : false),
  });
  const nodes = useMemo(() => nodesQ.data ?? [], [nodesQ.data]);
  const wanted = useServerScope((s) => s.server[page]);
  // A node removed since it was picked leaves this server picked.
  const node = nodes.find((n) => n.id === wanted);
  const selected = node?.id ?? THIS_SERVER;
  // Built from the id and name alone: `node` is a new object on every poll of
  // the list, and a new scope would re-key nothing but still re-render all.
  const nodeName = node?.name;
  const scope = useMemo(
    () => scopeFor(nodeName === undefined ? null : { id: selected, name: nodeName }),
    [selected, nodeName],
  );
  const state = useMemo(() => ({ page, nodes, selected }), [page, nodes, selected]);
  // A change made on the node itself reaches this panel only on an answer from
  // the node, carrying its count (see `@/api/dataRev`), and nothing else here
  // asks the node anything while its settings sit on screen. So the page asks
  // it the least there is, while shown.
  useQuery({
    queryKey: ['node-api', selected, 'rev-probe'],
    queryFn: async () =>
      (await apiClient.get<unknown>(`/nodes/${encodeURIComponent(selected)}/api/health`)).data ??
      null,
    enabled: node !== undefined && shown,
    refetchInterval: 5_000,
    staleTime: 0,
  });
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  const toolbarSlot = useMemo(() => ({ slot, setSlot }), [slot]);
  // For good once the first server is left, back to it included.
  const [first] = useState(selected);
  const [switched, setSwitched] = useState(false);
  if (!switched && selected !== first) setSwitched(true);
  return (
    <ApiScopeContext.Provider value={scope}>
      <ScopePageContext.Provider value={page}>
        <SwitchContext.Provider value={state}>
          <ToolbarSlotContext.Provider value={toolbarSlot}>
            <ScopeSwitchedContext.Provider value={switched}>
              <Fragment key={selected}>{children}</Fragment>
            </ScopeSwitchedContext.Provider>
          </ToolbarSlotContext.Provider>
        </SwitchContext.Provider>
      </ScopePageContext.Provider>
    </ApiScopeContext.Provider>
  );
}

/** The page's first row: which server it shows, once there is a node to pick,
 *  then whatever the page puts there, as children or through the slot (see
 *  `useToolbarSlot`). Nothing at all when both are empty. */
export function ScopeToolbar({ children }: { children?: ReactNode }) {
  const state = useContext(SwitchContext);
  const setSlot = useContext(ToolbarSlotContext)?.setSlot;
  const withSwitch = state !== null && state.nodes.length > 0;
  if (!withSwitch && !children) return null;
  return (
    // Fades in with the page it heads, as the row did when it was the page's.
    <div
      className="app-content-reveal"
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'flex-end',
        flexWrap: 'wrap',
        gap: 12,
        marginBottom: 24,
      }}
    >
      {withSwitch && <ServerBar state={state} />}
      {children}
      <div ref={setSlot} className="app-scope-slot" />
    </div>
  );
}

function useStateColor() {
  const { token } = theme.useToken();
  return (s: NodeState) =>
    s === 'online' ? token.colorSuccess : s === 'unauthorized' ? token.colorWarning : token.colorError;
}

function Dot({ color }: { color: string }) {
  return (
    <span
      aria-hidden="true"
      style={{
        width: 8,
        height: 8,
        borderRadius: '50%',
        flex: '0 0 auto',
        background: color,
      }}
    />
  );
}

/** Latency for a node that answers; its state otherwise. */
function useNodeMeta() {
  const { t } = useTranslation();
  return (s: NodeStatus) => {
    if (s.state !== 'online') return t(`nodes.state.${s.state}`);
    return s.latency_ms != null ? `${s.latency_ms} ms` : '';
  };
}

/** A node as the switch offers it; one the Inbounds page knows only from its
 *  inbounds comes without an address or a state. */
export type SwitchNode = Pick<NodeView, 'id' | 'name'> & Partial<Pick<NodeView, 'url' | 'status'>>;

/**
 * The server switch, one control at the row's start: grey text on this server
 * (or on all of them), and on a node the same control tinted and naming it.
 * The servers are picked from a list it opens.
 *
 * `edit` picks whose settings a page edits; `filter` picks whose rows a list
 * shows. A filter also offers every server at once, and a node that does not
 * answer stays a choice there: its rows are the last copy it gave.
 */
export function ServerSwitch({
  mode,
  nodes,
  value,
  onPick,
  busy = false,
}: {
  mode: 'edit' | 'filter';
  nodes: SwitchNode[];
  value: string;
  onPick: (id: string) => void;
  /** A pick is on its way: the page still shows `value` meanwhile. */
  busy?: boolean;
}) {
  const { t } = useTranslation();
  const stateColor = useStateColor();
  const meta = useNodeMeta();
  const [open, setOpen] = useState(false);
  const node = nodes.find((n) => n.id === value);
  const down = node?.status && node.status.state !== 'online' ? node.status : null;
  const tail = busy ? (
    <LoadingOutlined style={{ fontSize: 11 }} />
  ) : (
    <DownOutlined style={{ fontSize: 11 }} />
  );

  return (
    // Unfolds rightward from the row's start. Where that runs out of room (a
    // phone), it slides back inside the screen: antd's corner placements only
    // flip, and flipped it ran off the other edge and zoomed the page out.
    <Popover
      open={open}
      onOpenChange={setOpen}
      trigger="click"
      placement="bottomLeft"
      align={{ overflow: { shiftX: true, adjustY: true } }}
      arrow={false}
      destroyOnHidden
      content={
        <ServerList
          mode={mode}
          nodes={nodes}
          value={value}
          onPick={onPick}
          onDone={() => setOpen(false)}
        />
      }
    >
      {node ? (
        <button
          type="button"
          className="app-scope-here is-node"
          aria-label={
            mode === 'edit' ? `${t('inbounds.scopeEditingNode')}: ${node.name}` : undefined
          }
        >
          <CloudServerOutlined style={{ fontSize: 16 }} />
          <span className="app-scope-here-name">{node.name}</span>
          {/* Only what is wrong: an answering node needs no word about it. */}
          {down && (
            <span style={{ color: stateColor(down.state), whiteSpace: 'nowrap' }}>
              · {meta(down)}
            </span>
          )}
          {tail}
        </button>
      ) : (
        <button type="button" className="app-scope-here">
          {value === ALL_SERVERS ? (
            <ClusterOutlined style={{ fontSize: 16 }} />
          ) : (
            <HomeOutlined style={{ fontSize: 16 }} />
          )}
          {value === ALL_SERVERS ? t('inbounds.scopeAll') : t('inbounds.thisServer')}
          {tail}
        </button>
      )}
    </Popover>
  );
}

/** The switch in `ScopeToolbar`: a pick that would drop unsaved edits asks. */
function ServerBar({ state }: { state: SwitchState }) {
  const pointAt = usePointAt();
  const busy = useServerScope((s) => s.pending[state.page] !== null);
  return (
    <ServerSwitch
      mode="edit"
      nodes={state.nodes}
      value={state.selected}
      onPick={(id) => pointAt(state.page, id, { ahead: true })}
      busy={busy}
    />
  );
}

interface Entry {
  id: string;
  node: SwitchNode | null;
  disabled: boolean;
}

/** Past this many nodes the list gets a search field. */
const SEARCH_FROM = 6;

function hostOf(url: string): string {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return url.toLowerCase();
  }
}

function ServerList({
  mode,
  nodes: all,
  value,
  onPick,
  onDone,
}: {
  mode: 'edit' | 'filter';
  nodes: SwitchNode[];
  value: string;
  onPick: (id: string) => void;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const stateColor = useStateColor();
  const meta = useNodeMeta();
  const [query, setQuery] = useState('');
  // A node that does not answer has nothing to show or to take when a page
  // would edit it. The one already picked stays, to show the last copy it gave.
  const takes = (n: SwitchNode) =>
    mode === 'filter' || n.status?.state === 'online' || n.id === value;
  const tops = mode === 'filter' ? [ALL_SERVERS, THIS_SERVER] : [THIS_SERVER];
  // The arrows start from the server picked, as the list opens on it.
  const [active, setActive] = useState(() => {
    const ids = [...tops, ...all.filter(takes).map((n) => n.id)];
    return Math.max(ids.indexOf(value), 0);
  });
  // The keyboard's row is drawn once the keyboard is used: before that it would
  // be a second highlight beside the server picked.
  const [keyed, setKeyed] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  const label = (id: string) =>
    id === ALL_SERVERS ? t('inbounds.scopeAll') : t('inbounds.thisServer');
  const needle = query.trim().toLowerCase();
  const nodes = needle
    ? all.filter(
        (n) => n.name.toLowerCase().includes(needle) || hostOf(n.url ?? '').includes(needle),
      )
    : all;
  const entries: Entry[] = [
    ...tops
      .filter((id) => !needle || label(id).toLowerCase().includes(needle))
      .map((id) => ({ id, node: null, disabled: false })),
    ...nodes.map((n) => ({ id: n.id, node: n, disabled: !takes(n) })),
  ];
  const withSearch = all.length >= SEARCH_FROM;
  const pickable = entries.filter((e) => !e.disabled);
  const current = pickable[Math.min(active, pickable.length - 1)]?.id;

  const shownActive = withSearch && keyed ? current : undefined;
  // The picked server in view on opening, however far down the list it sits;
  // then the keyboard's row as it moves.
  useEffect(() => {
    listRef.current?.querySelector('.is-selected')?.scrollIntoView({ block: 'nearest' });
  }, []);
  useEffect(() => {
    if (shownActive !== undefined) {
      listRef.current?.querySelector('.is-active')?.scrollIntoView({ block: 'nearest' });
    }
  }, [shownActive]);

  const pick = (id: string) => {
    onDone();
    if (id !== value) onPick(id);
  };
  // On the search field only: there the arrows walk the list and Enter takes
  // the row they are on. A row's own Enter is its click.
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      const step = e.key === 'ArrowDown' ? 1 : -1;
      setKeyed(true);
      setActive((a) => (a + step + pickable.length) % Math.max(pickable.length, 1));
    } else if (e.key === 'Enter' && shownActive !== undefined) {
      e.preventDefault();
      pick(shownActive);
    }
  };

  const row = (e: Entry) => (
    <button
      key={e.id}
      type="button"
      role="option"
      aria-selected={e.id === value}
      disabled={e.disabled}
      className={`app-server-pick-item${e.id === value ? ' is-selected' : ''}${
        e.id === shownActive ? ' is-active' : ''
      }`}
      onClick={() => pick(e.id)}
    >
      {e.node ? (
        <Dot color={e.node.status ? stateColor(e.node.status.state) : 'var(--text-3)'} />
      ) : e.id === ALL_SERVERS ? (
        <ClusterOutlined />
      ) : (
        <HomeOutlined />
      )}
      <span className="app-server-pick-name">{e.node ? e.node.name : label(e.id)}</span>
      {e.node?.status && <span className="app-server-pick-meta">{meta(e.node.status)}</span>}
    </button>
  );

  return (
    <div>
      {withSearch && (
        <Input
          // Not on a touch screen: the keyboard would come up over the list.
          autoFocus={!window.matchMedia('(pointer: coarse)').matches}
          onKeyDown={onKeyDown}
          allowClear
          size="small"
          prefix={<SearchOutlined />}
          placeholder={t('inbounds.scopeSearch')}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setActive(0);
            setKeyed(true);
          }}
          style={{ marginBottom: 6 }}
        />
      )}
      <div ref={listRef} className="app-server-pick-list" role="listbox">
        {entries.length === 0 && (
          <div className="app-server-pick-head">{t('inbounds.scopeNothing')}</div>
        )}
        {entries.filter((e) => !e.node).map(row)}
        {nodes.length > 0 && (
          <div className="app-server-pick-head">
            {t('inbounds.scopeNodes', { count: all.length })}
          </div>
        )}
        {entries.filter((e) => e.node).map(row)}
      </div>
    </div>
  );
}
