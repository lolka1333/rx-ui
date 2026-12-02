import { describe, expect, it } from 'vitest';
import type { NodeClientShare, TrafficSnapshot } from '@/api/types';
import { mergeNodeTraffic } from './nodeTraffic';

const snap = (over: Partial<TrafficSnapshot>): TrafficSnapshot => ({
  online: false,
  uplink_total: 0,
  downlink_total: 0,
  uplink_bps: 0,
  downlink_bps: 0,
  ...over,
});
const share = (node: string, over: Partial<NodeClientShare>): NodeClientShare => ({
  node_id: node,
  node_name: node,
  uplink_total: 0,
  downlink_total: 0,
  uplink_bps: 0,
  downlink_bps: 0,
  online: false,
  fresh: true,
  gone: false,
  ...over,
});

describe('client traffic across nodes', () => {
  it('adds every node to what this server counted', () => {
    const merged = mergeNodeTraffic(
      { alice: snap({ uplink_total: 10, downlink_total: 20, uplink_bps: 1 }) },
      {
        alice: [
          share('de', { uplink_total: 100, downlink_total: 200, uplink_bps: 5 }),
          share('jp', { uplink_total: 1000, downlink_total: 2000 }),
        ],
      },
    );
    expect(merged.alice).toEqual(
      snap({ uplink_total: 1110, downlink_total: 2220, uplink_bps: 6 }),
    );
  });

  it('is online when it is online anywhere', () => {
    const merged = mergeNodeTraffic({ alice: snap({}) }, { alice: [share('de', { online: true })] });
    expect(merged.alice.online).toBe(true);
  });

  it('leaves clients the nodes do not have alone', () => {
    const local = { bob: snap({ uplink_total: 3 }) };
    expect(mergeNodeTraffic(local, {})).toEqual(local);
  });

  it('sums an email only the nodes know', () => {
    const merged = mergeNodeTraffic({}, { carol: [share('de', { downlink_total: 7 })] });
    expect(merged.carol.downlink_total).toBe(7);
  });
});
