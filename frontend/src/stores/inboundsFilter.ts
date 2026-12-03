import { create } from 'zustand';

/** Every server's inbounds. */
export const ALL_SERVERS = 'all';
/** This panel's own. */
export const THIS_SERVER = 'local';

/**
 * Whose inbounds the Inbounds page lists: every server's, this panel's own,
 * or one node's (its id; node ids never read `all` or `local`).
 *
 * A store rather than the page's own state for the reason `clientsFilter` is
 * one: the Nodes page opens the Inbounds page on one node. Not persisted, so a
 * reload lands on the whole list.
 */
interface InboundsFilterState {
  server: string;
  setServer: (server: string) => void;
}

export const useInboundsFilter = create<InboundsFilterState>((set) => ({
  server: ALL_SERVERS,
  setServer: (server) => set({ server }),
}));
