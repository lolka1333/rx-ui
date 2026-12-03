/**
 * The hooks around the server switch (`ServerScope.tsx`), apart from it so that
 * file exports components only.
 */
import { App } from 'antd';
import { useQueryClient, type QueryClient } from '@tanstack/react-query';
import { createContext, useContext, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { LOCAL_SCOPE, scopeFor } from '@/api/scope';
import type { NodeView } from '@/api/types';
import { THIS_SERVER } from '@/stores/inboundsFilter';
import { useServerScope, type ScopedPage } from '@/stores/serverScope';

/** Each page's name as the sidebar shows it, for the question. */
const PAGE_LABEL: Record<ScopedPage, string> = {
  outbounds: 'sidebar.outbounds',
  rules: 'sidebar.rules',
  xray: 'sidebar.settingsXray',
};

export interface SwitchState {
  page: ScopedPage;
  nodes: NodeView[];
  selected: string;
}

/** Set by `ServerScoped` for the page under it. A new value on every poll of
 *  the nodes (their latency moves), so only the switch reads it. */
export const SwitchContext = createContext<SwitchState | null>(null);

/** Set by `ServerScoped`: true once a switch has put the page up again, false
 *  while it is still the one that came up with the page around it. Content that
 *  is not the page's own first content fades in on its own (see XraySection). */
export const ScopeSwitchedContext = createContext(false);

/** Set by `ServerScoped`: which page is under it. Apart from `SwitchContext`
 *  so that a page wanting only its name is not re-rendered by every poll. */
export const ScopePageContext = createContext<ScopedPage | null>(null);

export interface ToolbarSlot {
  slot: HTMLElement | null;
  setSlot: (el: HTMLElement | null) => void;
}

/** Set by `ServerScoped`; `ScopeToolbar` fills it in (see `useToolbarSlot`). */
export const ToolbarSlotContext = createContext<ToolbarSlot | null>(null);

/**
 * Where a page's actions go when they live deep inside it rather than being
 * handed to `ScopeToolbar` as children: into the toolbar's row, beside the
 * server switch, instead of a second row under it. Null while the toolbar is
 * not up (no nodes, so no switch); the actions then stay where they are.
 */
export function useToolbarSlot(): HTMLElement | null {
  return useContext(ToolbarSlotContext)?.slot ?? null;
}

/**
 * The page tells whoever would point it at another server about edits it has
 * not saved (see `usePointAt`).
 */
export function useScopeDirty(dirty: boolean) {
  const page = useContext(ScopePageContext);
  const setDirty = useServerScope((s) => s.setDirty);
  useEffect(() => {
    if (!page) return;
    setDirty(page, dirty);
    return () => setDirty(page, false);
  }, [page, dirty, setDirty]);
}

/**
 * What each page needs to come up whole, as `[key, path]` on its server: the
 * query it shows nothing without, and those that would colour or fill it in a
 * moment later. The keys and paths are the pages' own; one that drifts from
 * them only stops being fetched ahead.
 */
const PAGE_DATA: Record<ScopedPage, readonly (readonly [readonly unknown[], string])[]> = {
  outbounds: [
    [['outbounds'], '/outbounds'],
    [['panel-settings'], '/settings/panel'],
    [['outbounds-stats'], '/outbounds/stats'],
  ],
  rules: [
    [['panel-settings'], '/settings/panel'],
    // The colour of each rule's target: an outbound, a reverse tunnel's user.
    [['outbounds'], '/outbounds'],
    [['clients-global', null], '/clients'],
  ],
  xray: [[['panel-settings'], '/settings/panel']],
};

/** Past this a slow server is switched to anyway, and loads in its own page. */
const AHEAD_WAIT_MS = 1500;

/** Fetch what `page` shows from `server`, unless it is in the cache already.
 *  A failure stays in the cache for the page to show; this never throws. */
function fetchAhead(qc: QueryClient, page: ScopedPage, server: string): Promise<unknown> {
  const scope = server === THIS_SERVER ? LOCAL_SCOPE : scopeFor({ id: server, name: '' });
  const loads = PAGE_DATA[page].map(([key, path]) =>
    qc
      .ensureQueryData({
        queryKey: scope.key(...key),
        queryFn: async () => (await apiClient.get<unknown>(`${scope.base}${path}`)).data,
      })
      .catch(() => undefined),
  );
  return Promise.race([
    Promise.all(loads),
    new Promise((resolve) => window.setTimeout(resolve, AHEAD_WAIT_MS)),
  ]);
}

/**
 * Point a page at a server, asking first when that throws away edits the page
 * has not saved: the switch remounts it. `then` runs once it is done, not when
 * the operator declines.
 *
 * `ahead` is for the switch on the page itself: the page stays on its server
 * until the other one's data is in, then swaps to it in one go. Remounted with
 * nothing to show, it would stand empty for as long as the node takes to answer.
 */
export function usePointAt() {
  const { t } = useTranslation();
  const { modal } = App.useApp();
  const qc = useQueryClient();
  return (
    page: ScopedPage,
    server: string,
    { then, ahead = false }: { then?: () => void; ahead?: boolean } = {},
  ) => {
    const { server: current, dirty } = useServerScope.getState();
    const go = async () => {
      const { setPending } = useServerScope.getState();
      // Also drops a pick still on its way: the latest one wins.
      setPending(page, ahead ? server : null);
      if (ahead) {
        await fetchAhead(qc, page, server);
        if (useServerScope.getState().pending[page] !== server) return;
        setPending(page, null);
      }
      useServerScope.getState().setServer(page, server);
      then?.();
    };
    if (current[page] === server || !dirty[page]) {
      void go();
      return;
    }
    modal.confirm({
      title: t('inbounds.switchUnsavedTitle'),
      // Named: asked from the Nodes page, "this page" would be the wrong one.
      content: t('inbounds.switchUnsavedText', { page: t(PAGE_LABEL[page]) }),
      okText: t('inbounds.switchUnsavedOk'),
      okButtonProps: { danger: true },
      cancelText: t('common.cancel'),
      onOk: () => {
        void go();
      },
    });
  };
}
