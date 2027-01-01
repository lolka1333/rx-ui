/** The Nodes page on a phone: a card per node with what an operator looks for
 *  first — does it answer, how loaded it is, who is on it. The table needs a
 *  thousand pixels for the same; everything else is in the node's sheet, one
 *  tap away (NodeSheet.tsx). */
import { Button, Dropdown, theme } from 'antd';
import type { MenuProps } from 'antd';
import { MoreOutlined, PlusOutlined, UserOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import type { NodeState, NodeView } from '@/api/types';
import { fmtBytes } from '@/lib/format';
import {
  TRAFFIC_LIVE,
  isMoving,
  loadOf,
  onlineCount,
  xrayAhead,
  type NodeShares,
} from './figures';
import { Dot, PhoneBar, Pill } from './parts';

/** The page's name and its one action. Stays at the top as the cards scroll. */
export function NodesBar({ onAdd }: { onAdd: () => void }) {
  const { t } = useTranslation();
  return (
    <div className="app-nodes-bar">
      <h1>{t('sidebar.nodes')}</h1>
      <Button
        type="primary"
        shape="circle"
        icon={<PlusOutlined />}
        aria-label={t('nodes.add')}
        onClick={onAdd}
      />
    </div>
  );
}

/** CPU, memory and disk, side by side, each with its figure: there is no
 *  hovering a bar for it on a phone. */
export function NodeLoad({ node }: { node: NodeView }) {
  if (!node.status.info) return null;
  const { cpu, ram, disk } = loadOf(node.status.info);
  const gauges = [
    { name: 'CPU', pct: cpu },
    { name: 'RAM', pct: ram },
    ...(disk != null ? [{ name: 'Disk', pct: disk }] : []),
  ];
  return (
    <div className="app-node-load">
      {gauges.map(({ name, pct }) => (
        <div key={name}>
          <div className="app-node-load-label">
            <span>{name}</span>
            <span>{pct}%</span>
          </div>
          <PhoneBar pct={pct} />
        </div>
      ))}
    </div>
  );
}

/** Both ways since the node was added; the arrows turn blue while it moves. */
export function NodeTraffic({ node, shares }: { node: NodeView; shares: NodeShares }) {
  const { t } = useTranslation();
  if (!node.traffic.updated_at) return <span>{t('nodes.trafficNotRead')}</span>;
  const arrow = isMoving(shares) ? { color: TRAFFIC_LIVE } : undefined;
  return (
    <span className="app-node-traffic">
      <span>
        <span style={arrow}>↑</span> {fmtBytes(node.traffic.uplink_total)}
      </span>
      <span>
        <span style={arrow}>↓</span> {fmtBytes(node.traffic.downlink_total)}
      </span>
    </span>
  );
}

/** The address without its scheme and secret prefix: enough to tell nodes apart,
 *  and nothing that should not be read over a shoulder. */
function hostOf(url: string): string {
  return url.replace(/^https?:\/\//, '').split('/')[0];
}

interface NodeCardsProps {
  nodes: NodeView[];
  sharesOf: (id: string) => NodeShares;
  /** The newest stable xray, when GitHub answered. */
  latest: string | null;
  /** This panel's version: a node on another one is marked. */
  ownVersion: string | null;
  stateColor: (s: NodeState) => string;
  menuOf: (n: NodeView) => MenuProps;
  onOpen: (n: NodeView) => void;
  onXray: (n: NodeView) => void;
}

export function NodeCards({
  nodes,
  sharesOf,
  latest,
  ownVersion,
  stateColor,
  menuOf,
  onOpen,
  onXray,
}: NodeCardsProps) {
  const { t } = useTranslation();
  const { token } = theme.useToken();
  return (
    <div className="app-node-cards">
      {nodes.map((n) => {
        const { state, latency_ms, info } = n.status;
        const shares = sharesOf(n.id);
        const ahead = xrayAhead(n, latest);
        const outdated = ahead !== null && ahead > 0;
        const otherPanel = info != null && ownVersion != null && info.panel_version !== ownVersion;
        return (
          <div key={n.id} className="app-node-card">
            <div className="app-node-card-head">
              <Dot color={stateColor(state)} label={t(`nodes.state.${state}`)} />
              {/* The button is the name, its tap area the whole card. */}
              <button type="button" className="app-node-card-open" onClick={() => onOpen(n)}>
                <span className="app-node-card-name">{n.name}</span>
                {state === 'online' ? (
                  <span className="app-node-card-sub is-address">{hostOf(n.url)}</span>
                ) : (
                  <span className="app-node-card-sub" style={{ color: stateColor(state) }}>
                    {t(`nodes.state.${state}`)}
                  </span>
                )}
              </button>
              {state === 'online' && latency_ms != null && (
                <span className="app-node-card-ping">{latency_ms} ms</span>
              )}
              <Dropdown trigger={['click']} placement="bottomRight" menu={menuOf(n)}>
                <Button
                  type="text"
                  className="app-node-card-more"
                  icon={<MoreOutlined />}
                  aria-label={t('nodes.actions')}
                />
              </Dropdown>
            </div>

            <NodeLoad node={n} />

            {info && (
              <div className="app-node-card-foot">
                <span aria-label={t('nodes.clientsOnline', { online: onlineCount(shares), total: n.traffic.clients })}>
                  <UserOutlined aria-hidden /> {onlineCount(shares)} / {n.traffic.clients}
                </span>
                <NodeTraffic node={n} shares={shares} />
              </div>
            )}

            {/* Only what asks for something: a healthy node has no such line. */}
            {info && (outdated || !info.xray_running || otherPanel) && (
              <div className="app-node-card-note">
                <span>
                  Xray {info.xray_version ?? '?'}{' '}
                  {!info.xray_running && (
                    <Pill fg={token.colorWarningText} bg={token.colorWarningBg}>
                      {t('nodes.xrayStopped')}
                    </Pill>
                  )}
                  {otherPanel && (
                    <span style={{ display: 'block', color: token.colorWarningText }}>
                      {t('nodes.panelColumn')} {info.panel_version ? `v${info.panel_version}` : '?'}
                    </span>
                  )}
                </span>
                {outdated && (
                  <button
                    type="button"
                    className="app-node-update"
                    aria-label={t('nodes.xray.updateAvailable', { tag: latest })}
                    onClick={() => onXray(n)}
                  >
                    ↑ {latest}
                  </button>
                )}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
