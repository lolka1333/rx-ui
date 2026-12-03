/**
 * Noticing changes this page did not make.
 *
 * The panel counts every change made through its API and stamps the count on
 * every answer (`x-data-rev`, `<run>.<count>`; see the backend's `data_rev`).
 * Most lists here are read on a timer or only when shown, so a change made
 * elsewhere (the main panel acting on this one as its node, or a second tab)
 * stayed out of sight until a reload. The polls that run anyway carry the
 * count; when it moves past this page's own writes, the data is read again.
 */

export const DATA_REV_HEADER = 'x-data-rev';

/**
 * A node's own count, on an answer passed through from it: the node's settings
 * shown here (see `@/api/scope`) are read again when someone changes them on
 * the node itself. `x-data-rev` on the same answer is this panel's.
 */
export const NODE_DATA_REV_HEADER = 'x-node-data-rev';

/** The node a call went to through this panel, from its URL; null otherwise. */
export function nodeOfUrl(url: string | undefined): string | null {
  const m = /^\/?nodes\/([^/]+)\/api\//.exec(url ?? '');
  return m ? decodeURIComponent(m[1]) : null;
}

interface Rev {
  run: string;
  count: number;
}

function parse(raw: unknown): Rev | null {
  if (typeof raw !== 'string') return null;
  const dot = raw.lastIndexOf('.');
  if (dot <= 0) return null;
  const count = Number(raw.slice(dot + 1));
  if (!Number.isSafeInteger(count) || count < 0) return null;
  return { run: raw.slice(0, dot), count };
}

/** The methods the panel never counts as a change. */
export function isWrite(method: string | undefined): boolean {
  const m = (method ?? 'get').toLowerCase();
  return m !== 'get' && m !== 'head' && m !== 'options';
}

export interface RevTracker {
  /**
   * Take one answer's count. True when the data changed by another hand since
   * the last answer seen, i.e. when the page should read its data again.
   *
   * `ownWrite`: the answer is to a write this page made. Its own change moves
   * the count by exactly one, and the page that made it refreshes what it
   * touched by itself; anything more means someone else wrote too.
   */
  observe: (raw: unknown, ownWrite: boolean) => boolean;
  /** Forget the count, as after signing out. */
  reset: () => void;
}

export function createRevTracker(): RevTracker {
  let seen: Rev | null = null;
  return {
    observe(raw, ownWrite) {
      const rev = parse(raw);
      if (!rev) return false;
      const prev = seen;
      // The first answer only sets the mark: whatever the page holds came
      // from this same panel a moment ago.
      if (!prev) {
        seen = rev;
        return false;
      }
      // The panel restarted: its count began again, and a backup restore or a
      // change made while it was down is no less a change.
      if (rev.run !== prev.run) {
        seen = rev;
        return true;
      }
      // An answer overtaken by a later one on the way back.
      if (rev.count <= prev.count) return false;
      seen = rev;
      return !(ownWrite && rev.count === prev.count + 1);
    },
    reset() {
      seen = null;
    },
  };
}

/**
 * Query keys a change through the API cannot touch, left alone when the data is
 * read again: GitHub's release list, the xray build's capabilities, the log.
 */
export const UNTOUCHED_BY_WRITES: ReadonlySet<string> = new Set([
  'xray-releases',
  'finalmask-support',
  'logs',
]);
