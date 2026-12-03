/**
 * The hooks around the server switch (`ServerScope.tsx`), apart from it so that
 * file exports components only.
 */
import { App } from 'antd';
import { createContext, useContext, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import type { NodeView } from '@/api/types';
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
 * Point a page at a server, asking first when that throws away edits the page
 * has not saved: the switch remounts it. `then` runs once it is done, not when
 * the operator declines.
 */
export function usePointAt() {
  const { t } = useTranslation();
  const { modal } = App.useApp();
  return (page: ScopedPage, server: string, then?: () => void) => {
    const { server: current, dirty, setServer } = useServerScope.getState();
    const go = () => {
      setServer(page, server);
      then?.();
    };
    if (current[page] === server || !dirty[page]) {
      go();
      return;
    }
    modal.confirm({
      title: t('inbounds.switchUnsavedTitle'),
      // Named: asked from the Nodes page, "this page" would be the wrong one.
      content: t('inbounds.switchUnsavedText', { page: t(PAGE_LABEL[page]) }),
      okText: t('inbounds.switchUnsavedOk'),
      okButtonProps: { danger: true },
      cancelText: t('common.cancel'),
      onOk: go,
    });
  };
}
