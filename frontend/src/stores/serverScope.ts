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
  /**
   * The server a switch on the page is fetching ahead of switching to it (see
   * `usePointAt`), or null. The page stays on its server meanwhile.
   */
  pending: Record<ScopedPage, string | null>;
  setPending: (page: ScopedPage, server: string | null) => void;
}

export const useServerScope = create<ServerScopeState>((set) => ({
  server: { outbounds: THIS_SERVER, rules: THIS_SERVER, xray: THIS_SERVER },
  setServer: (page, server) => set((s) => ({ server: { ...s.server, [page]: server } })),
  dirty: { outbounds: false, rules: false, xray: false },
  setDirty: (page, dirty) =>
    set((s) => (s.dirty[page] === dirty ? s : { dirty: { ...s.dirty, [page]: dirty } })),
  pending: { outbounds: null, rules: null, xray: null },
  setPending: (page, server) =>
    set((s) => (s.pending[page] === server ? s : { pending: { ...s.pending, [page]: server } })),
}));
