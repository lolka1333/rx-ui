/** What the Nodes page works out before it draws: the same for the table on a
 *  wide screen and for the phone's cards. */
import { useState } from 'react';
import dayjs from 'dayjs';
import utc from 'dayjs/plugin/utc';
import type { Client, NodeClientShare, NodeInfo, NodeView } from '@/api/types';
import { compareXrayTags } from '@/lib/xrayVersion';
import type { TrafficSnapshotMap } from '@/pages/Clients/groups';

// Expiries and the traffic stamp are UTC from SQLite; shown in local time.
dayjs.extend(utc);

export type NodeShares = { email: string; share: NodeClientShare }[];

/** `TrafficCell`'s colour for bytes moving now. */
export const TRAFFIC_LIVE = '#60a5fa';
/** The dashboard's own gauge colours, so a number reads the same on both. */
export const MEMORY_COLOR = '#06b6d4';
export const DISK_COLOR = '#22d3ee';
/** An expiry this close shows amber. */
const EXPIRY_WARN_MS = 3 * 24 * 3600 * 1000;
/** The client list's pages: the Clients tab's sizes and default. */
const CLIENT_PAGE_SIZES = [10, 25, 50, 100];
const CLIENT_PAGE_SIZE = 25;

/** A node's load, in whole percent. */
export function loadOf(info: NodeInfo) {
  const share = (used: number, total: number) => Math.round((used / total) * 100);
  return {
    cpu: Math.round(info.cpu_percent),
    ram: info.memory_total_bytes > 0 ? share(info.memory_used_bytes, info.memory_total_bytes) : 0,
    // Zero when the node could not tell which disk it runs from: no bar then.
    disk: info.disk_total_bytes > 0 ? share(info.disk_used_bytes, info.disk_total_bytes) : null,
  };
}

/** How the newest stable xray stands to the node's: above zero, there is an
 *  update. `null` when there is nothing to compare. It is the official releases
 *  that are compared with, so a node last installed from a fork says nothing. */
export function xrayAhead(node: NodeView, latest: string | null): number | null {
  const source = localStorage.getItem(`xray-installed-src:${node.id}`) ?? 'official';
  return source === 'official' ? compareXrayTags(latest, node.status.info?.xray_version) : null;
}

/** Bytes moving on the node now: while any of its clients is, as on the Clients
 *  page. */
export function isMoving(shares: NodeShares): boolean {
  return shares.some(({ share }) => share.uplink_bps > 0 || share.downlink_bps > 0);
}

export function onlineCount(shares: NodeShares): number {
  return shares.filter(({ share }) => share.online).length;
}

/** What the node's rows of one user say, folded into one line: the user's
 *  terms are the same on every row (they are kept in step), a row per inbound. */
interface UserTerms {
  /** `null` when any row is unlimited. */
  limit: number | null;
  /** The soonest. */
  expiresAt: string | null;
  /** Why the user is off on this node: set only when every row is. */
  off: string | null;
  inbounds: string[];
}

function termsOf(rows: Client[], inboundTag: (id: string) => string | undefined): UserTerms {
  const limits = rows.map((r) => r.traffic_limit_bytes);
  const expiries = rows.map((r) => r.expires_at).filter((e): e is string => e != null);
  return {
    limit:
      rows.length === 0 || limits.some((l) => l == null || l <= 0)
        ? null
        : Math.max(...limits.map((l) => l ?? 0)),
    // SQLite's `YYYY-MM-DD HH:MM:SS` sorts as text.
    expiresAt: expiries.length ? expiries.reduce((a, b) => (b < a ? b : a)) : null,
    off:
      rows.length > 0 && rows.every((r) => !r.enabled)
        ? (rows.find((r) => r.disabled_reason)?.disabled_reason ?? 'manual')
        : null,
    inbounds: [...new Set(rows.map((r) => inboundTag(r.inbound_id) ?? '?'))],
  };
}

/** One client of a node, worked out: its terms, and its traffic against them. */
export function clientFigures(
  email: string,
  share: NodeClientShare,
  rows: Client[],
  inboundTag: (id: string) => string | undefined,
  totals: TrafficSnapshotMap,
) {
  const terms = termsOf(rows, inboundTag);
  const here = share.uplink_total + share.downlink_total;
  const everywhere = totals[email];
  const total = everywhere ? everywhere.uplink_total + everywhere.downlink_total : here;
  const expires = terms.expiresAt ? dayjs.utc(terms.expiresAt).local() : null;
  return {
    terms,
    here,
    total,
    pct: terms.limit ? Math.min(100, (total / terms.limit) * 100) : 0,
    expires: expires && {
      short: expires.format(expires.year() === dayjs().year() ? 'DD.MM' : 'DD.MM.YY'),
      full: expires.format('DD.MM.YYYY HH:mm'),
      soon: expires.diff(dayjs()) < EXPIRY_WARN_MS,
    },
    moving: share.uplink_bps > 0 || share.downlink_bps > 0,
  };
}

/** The client list, who is on now first, a page at a time. */
export function useClientPages(rows: NodeShares) {
  const sorted = [...rows].sort(
    (a, b) => Number(b.share.online) - Number(a.share.online) || a.email.localeCompare(b.email),
  );
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(CLIENT_PAGE_SIZE);
  // Held in range: clients that leave the node can take the last page with them.
  const current = Math.min(page, Math.max(1, Math.ceil(sorted.length / pageSize)));
  return {
    shown: sorted.slice((current - 1) * pageSize, current * pageSize),
    // A list that fits the smallest page has nothing to turn.
    paged: sorted.length > CLIENT_PAGE_SIZES[0],
    pager: {
      size: 'small' as const,
      current,
      pageSize,
      total: sorted.length,
      pageSizeOptions: CLIENT_PAGE_SIZES,
      onChange: (p: number, size: number) => {
        setPage(p);
        setPageSize(size);
      },
    },
  };
}

/** When the node's traffic was last read, in local time. */
export function readAt(stamp: string): string {
  return dayjs.utc(stamp).local().format('DD.MM HH:mm:ss');
}
