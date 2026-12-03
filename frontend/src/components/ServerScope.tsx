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
 * a handful of nodes.
 */
import { Input, Popover, theme } from 'antd';
import {
  CloudServerOutlined,
  DownOutlined,
  HomeOutlined,
  SearchOutlined,
} from '@ant-design/icons';
import { useQuery } from '@tanstack/react-query';
import { Fragment, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { ApiScopeContext, scopeFor } from '@/api/scope';
import type { NodeState, NodeView } from '@/api/types';
import { THIS_SERVER } from '@/stores/inboundsFilter';
import { useNav, type NavPage } from '@/stores/nav';
import { useServerScope, type ScopedPage } from '@/stores/serverScope';
import {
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
  return (
    <ApiScopeContext.Provider value={scope}>
      <SwitchContext.Provider value={state}>
        <ToolbarSlotContext.Provider value={toolbarSlot}>
          <Fragment key={selected}>{children}</Fragment>
        </ToolbarSlotContext.Provider>
      </SwitchContext.Provider>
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
  return (n: NodeView) => {
    if (n.status.state !== 'online') return t(`nodes.state.${n.status.state}`);
    return n.status.latency_ms != null ? `${n.status.latency_ms} ms` : '';
  };
}

/**
 * One control either way, at the row's start: grey text on this server, and on
 * a node the same control tinted and naming it, since a save there lands on
 * another machine. The way back is the list's first entry.
 */
function ServerBar({ state }: { state: SwitchState }) {
  const { t } = useTranslation();
  const stateColor = useStateColor();
  const meta = useNodeMeta();
  const node = state.nodes.find((n) => n.id === state.selected);

  return (
    <ServerPicker state={state}>
      {node ? (
        <button
          type="button"
          className="app-scope-here is-node"
          aria-label={`${t('inbounds.scopeEditingNode')}: ${node.name}`}
        >
          <CloudServerOutlined style={{ fontSize: 16 }} />
          <span className="app-scope-here-name">{node.name}</span>
          {/* Only what is wrong: an answering node needs no word about it. */}
          {node.status.state !== 'online' && (
            <span style={{ color: stateColor(node.status.state), whiteSpace: 'nowrap' }}>
              · {meta(node)}
            </span>
          )}
          <DownOutlined style={{ fontSize: 11 }} />
        </button>
      ) : (
        <button type="button" className="app-scope-here">
          <HomeOutlined style={{ fontSize: 16 }} />
          {t('inbounds.thisServer')}
          <DownOutlined style={{ fontSize: 11 }} />
        </button>
      )}
    </ServerPicker>
  );
}

/** Unfolds rightward from the switch at the row's start. Where that runs out
 *  of room (a phone), it slides back inside the screen: antd's corner
 *  placements only flip, and flipped it ran off the other edge and zoomed the
 *  page out. */
function ServerPicker({ state, children }: { state: SwitchState; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <Popover
      open={open}
      onOpenChange={setOpen}
      trigger="click"
      placement="bottomLeft"
      align={{ overflow: { shiftX: true, adjustY: true } }}
      arrow={false}
      destroyOnHidden
      content={<ServerList state={state} onDone={() => setOpen(false)} />}
    >
      {children}
    </Popover>
  );
}

interface Entry {
  id: string;
  node: NodeView | null;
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

function ServerList({ state, onDone }: { state: SwitchState; onDone: () => void }) {
  const { t } = useTranslation();
  const pointAt = usePointAt();
  const stateColor = useStateColor();
  const meta = useNodeMeta();
  const [query, setQuery] = useState('');
  // The arrows start from the server picked, as the list opens on it.
  const [active, setActive] = useState(() => {
    const ids = [
      THIS_SERVER,
      ...state.nodes
        .filter((n) => n.status.state === 'online' || n.id === state.selected)
        .map((n) => n.id),
    ];
    return Math.max(ids.indexOf(state.selected), 0);
  });
  // The keyboard's row is drawn once the keyboard is used: before that it would
  // be a second highlight beside the server picked.
  const [keyed, setKeyed] = useState(false);
  const listRef = useRef<HTMLDivElement>(null);

  const needle = query.trim().toLowerCase();
  const nodes = needle
    ? state.nodes.filter(
        (n) => n.name.toLowerCase().includes(needle) || hostOf(n.url).includes(needle),
      )
    : state.nodes;
  const here = t('inbounds.thisServer');
  const entries: Entry[] = [
    ...(!needle || here.toLowerCase().includes(needle)
      ? [{ id: THIS_SERVER, node: null, disabled: false }]
      : []),
    // A node that does not answer has nothing to show or to take. The one
    // already picked stays, to show the last copy it gave.
    ...nodes.map((n) => ({
      id: n.id,
      node: n,
      disabled: n.status.state !== 'online' && n.id !== state.selected,
    })),
  ];
  const withSearch = state.nodes.length >= SEARCH_FROM;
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
    if (id !== state.selected) pointAt(state.page, id);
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
      aria-selected={e.id === state.selected}
      disabled={e.disabled}
      className={`app-server-pick-item${e.id === state.selected ? ' is-selected' : ''}${
        e.id === shownActive ? ' is-active' : ''
      }`}
      onClick={() => pick(e.id)}
    >
      {e.node ? <Dot color={stateColor(e.node.status.state)} /> : <HomeOutlined />}
      <span className="app-server-pick-name">{e.node ? e.node.name : here}</span>
      {e.node && <span className="app-server-pick-meta">{meta(e.node)}</span>}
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
            {t('inbounds.scopeNodes', { count: state.nodes.length })}
          </div>
        )}
        {entries.filter((e) => e.node).map(row)}
      </div>
    </div>
  );
}
