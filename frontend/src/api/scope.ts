/**
 * Which server a part of the page talks to: this panel, or a node through it.
 *
 * A node is an ordinary panel with the same API, reached through this one at
 * `/nodes/<id>/api/…` (the passthrough). So a page or form written for this
 * panel works on a node unchanged if it takes its addresses from here: the
 * Outbounds and Rules pages and the Xray settings do, under a server switch,
 * and so do the forms and fields they hold.
 *
 * Query keys come from here too. This panel's stay as they are, so every other
 * page's invalidations keep reaching them; a node's go under
 * `['node-api', <id>, …]`, where nothing aimed at this panel's data can mix
 * them up with it.
 */
import { createContext, useContext } from 'react';
import type { QueryKey } from '@tanstack/react-query';

export interface ScopeNode {
  id: string;
  name: string;
}

export interface ApiScope {
  /** Put before every path: `''` here, `/nodes/<id>/api` for a node. */
  base: string;
  /** The node, when it is one. */
  node: ScopeNode | null;
  /** A query key for this server's copy of the data. */
  key: (...parts: readonly unknown[]) => QueryKey;
}

export const LOCAL_SCOPE: ApiScope = {
  base: '',
  node: null,
  key: (...parts) => parts,
};

export function scopeFor(node: ScopeNode | null): ApiScope {
  if (!node) return LOCAL_SCOPE;
  return {
    base: `/nodes/${node.id}/api`,
    node,
    key: (...parts) => ['node-api', node.id, ...parts],
  };
}

export const ApiScopeContext = createContext<ApiScope>(LOCAL_SCOPE);

export function useApiScope(): ApiScope {
  return useContext(ApiScopeContext);
}
