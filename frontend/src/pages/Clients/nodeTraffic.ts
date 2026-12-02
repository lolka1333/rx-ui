/** On the Clients page: a client's traffic is what it used on
 *  this server plus what every node reports for the same email. Kept apart
 *  from the component so the arithmetic is tested on its own. */
import type { NodeClientShare, TrafficSnapshot } from '@/api/types';
import type { TrafficSnapshotMap } from './groups';

/** `GET /api/nodes/traffic`: every email's shares, one per node that has it. */
export type NodeSharesMap = Record<string, NodeClientShare[]>;

/** Local snapshot + node shares, per email. Totals and rates add up; a client
 *  is online if it is online anywhere. An email only the nodes know is still
 *  summed, so a client added here later shows its history at once. */
export function mergeNodeTraffic(local: TrafficSnapshotMap, shares: NodeSharesMap): TrafficSnapshotMap {
  const out: TrafficSnapshotMap = { ...local };
  for (const [email, list] of Object.entries(shares)) {
    const base: TrafficSnapshot = out[email] ?? {
      online: false,
      uplink_total: 0,
      downlink_total: 0,
      uplink_bps: 0,
      downlink_bps: 0,
    };
    out[email] = list.reduce<TrafficSnapshot>(
      (acc, s) => ({
        online: acc.online || s.online,
        uplink_total: acc.uplink_total + s.uplink_total,
        downlink_total: acc.downlink_total + s.downlink_total,
        uplink_bps: acc.uplink_bps + s.uplink_bps,
        downlink_bps: acc.downlink_bps + s.downlink_bps,
      }),
      base,
    );
  }
  return out;
}
