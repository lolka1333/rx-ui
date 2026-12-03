import { create } from 'zustand';
import { THIS_SERVER } from './inboundsFilter';

/** The pages that edit one server's settings at a time. */
export type ScopedPage = 'outbounds' | 'rules' | 'xray';

/**
 * Whose settings each of those pages shows: this panel's (`THIS_SERVER`) or a
 * node's (its id). Per page, so looking at a node's rules does not quietly
 * point the Xray settings at it too.
 *
 * A store rather than the pages' own state so the Nodes page can open one of
 * them on a node. Not persisted: a reload lands on this server, the one an
 * operator least expects to be editing by accident.
 */
interface ServerScopeState {
  server: Record<ScopedPage, string>;
  setServer: (page: ScopedPage, server: string) => void;
  /**
   * Whether the page holds edits not saved yet. Pointing it at another server
   * remounts it and takes them away, so whatever does that asks first.
   */
  dirty: Record<ScopedPage, boolean>;
  setDirty: (page: ScopedPage, dirty: boolean) => void;
}

export const useServerScope = create<ServerScopeState>((set) => ({
  server: { outbounds: THIS_SERVER, rules: THIS_SERVER, xray: THIS_SERVER },
  setServer: (page, server) => set((s) => ({ server: { ...s.server, [page]: server } })),
  dirty: { outbounds: false, rules: false, xray: false },
  setDirty: (page, dirty) =>
    set((s) => (s.dirty[page] === dirty ? s : { dirty: { ...s.dirty, [page]: dirty } })),
}));
