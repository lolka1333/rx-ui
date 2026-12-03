import axios from 'axios';
import { QueryClient } from '@tanstack/react-query';
import { useAuth } from '@/stores/auth';
import { clearOverviewCache } from '@/lib/overviewCache';
import {
  DATA_REV_HEADER,
  NODE_DATA_REV_HEADER,
  UNTOUCHED_BY_WRITES,
  createRevTracker,
  isWrite,
  nodeOfUrl,
  type RevTracker,
} from './dataRev';

// Single QueryClient instance shared between the React provider tree and
// the 401 interceptor below — the latter needs to cancel every in-flight
// query after the auth store is cleared, otherwise the dashboard/logs
// pollers keep hitting /api with a stale Authorization header and the
// server logs fill with 401s.
//
// `retry: 0`: the dashboard and logs views run on `refetchInterval`
// (5s / 3s). A built-in retry would double the request rate against a
// flapping backend for no extra coverage — the next polling tick is the
// natural retry. One-off queries that genuinely need a retry can opt in
// per-query.
export const queryClient = new QueryClient({
  defaultOptions: {
    queries: { retry: 0, staleTime: 30_000 },
  },
});

export const apiClient = axios.create({
  // Relative on purpose: resolves against the document's `<base href>` (which
  // the backend stamps as `/` at the root or `/<prefix>/` under a secret URL
  // prefix), so API calls land under the same mount as the SPA. An absolute
  // `/api` would always hit the host root and 404 whenever the panel is mounted
  // under a prefix.
  baseURL: 'api',
  timeout: 15_000,
});

apiClient.interceptors.request.use((config) => {
  // Defensive: if sessionStorage is corrupted or the zustand store throws
  // during getState (e.g. malformed persisted blob), the unhandled error
  // would break *every* outgoing request. Fall back to no Authorization
  // header — the backend will return 401, the response interceptor below
  // will then run logout()/clear() and put the user back at the login screen
  // where the broken storage gets overwritten on the next successful login.
  let token: string | null = null;
  try {
    token = useAuth.getState().token;
  } catch (e) {
    console.warn('auth store read failed in request interceptor', e);
  }
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

// A change made elsewhere: read again whatever the page shows (see `dataRev`).
// Only the queries in use refetch; the rest are marked stale for their next
// mount. `cancelRefetch: false` lets a read already on its way finish rather
// than throwing it away for a second one: the answer that brought the news is
// one of them.
const revs = createRevTracker();
// One per node, for what this panel shows of it (`['node-api', id, …]`): its
// count moves with changes made on the node itself, which this panel's never
// sees.
const nodeRevs = new Map<string, RevTracker>();

const touchedByWrites = (key: readonly unknown[]) =>
  // Anywhere in the key: a node's copy sits under `['node-api', id, …]`.
  !key.some((part) => typeof part === 'string' && UNTOUCHED_BY_WRITES.has(part));

apiClient.interceptors.response.use(
  (resp) => {
    const ownWrite = isWrite(resp.config.method);
    if (revs.observe(resp.headers[DATA_REV_HEADER], ownWrite)) {
      void queryClient.invalidateQueries(
        { predicate: (q) => touchedByWrites(q.queryKey) },
        { cancelRefetch: false },
      );
    }
    const node = nodeOfUrl(resp.config.url);
    const nodeRev: unknown = resp.headers[NODE_DATA_REV_HEADER];
    if (node && nodeRev !== undefined) {
      let tracker = nodeRevs.get(node);
      if (!tracker) {
        tracker = createRevTracker();
        nodeRevs.set(node, tracker);
      }
      if (tracker.observe(nodeRev, ownWrite)) {
        void queryClient.invalidateQueries(
          {
            predicate: (q) =>
              q.queryKey[0] === 'node-api' && q.queryKey[1] === node && touchedByWrites(q.queryKey),
          },
          { cancelRefetch: false },
        );
      }
    }
    return resp;
  },
  (err) => {
    if (err.response?.status === 401) {
      revs.reset();
      nodeRevs.clear();
      // Drop auth first so any query restarted by clear() reads a null
      // token and is short-circuited at the request interceptor.
      useAuth.getState().logout();
      // Cancel every in-flight poll (dashboard 5s, logs 3s) and clear the
      // cache so the next login starts clean. Without this the pollers
      // keep firing without an Authorization header → cascading 401s.
      queryClient.cancelQueries();
      queryClient.clear();
      // The session snapshot seeds the sidebar plaque on reload; drop it with
      // the rest of the cache so a logged-out tab can't paint a stale status.
      clearOverviewCache();
    }
    return Promise.reject(err);
  },
);
