import { Modal, Collapse, Alert, Typography, Segmented, Input, theme } from 'antd';
import { ToolOutlined, GlobalOutlined, CheckOutlined, LinkOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import { ApiScopeContext } from '@/api/scope';
import { GeofilesPanel } from '@/components/GeofilesPanel';
import { LoadError } from '@/components/LoadState';
import { compareXrayTags, MIN_XRAY_TAG } from '@/lib/xrayVersion';
import type { XrayRelease } from '@/api/types';
import { fmtAgo, fmtSize, useXrayUpdate } from './xrayUpdate';

interface Props {
  open: boolean;
  onClose: () => void;
  currentVersion: string | null;
  /** Install on this node instead, through its API. The release list is the
   *  node's too: which archive fits depends on the platform it runs on. So are
   *  the geofiles below it: the node's lists, their source and their refresh. */
  node?: { id: string; name: string };
}

export function XrayUpdatesModal({ open, onClose, currentVersion, node }: Props) {
  const { t, i18n } = useTranslation();
  const {
    scope,
    source,
    setSource,
    link,
    setLink,
    releases,
    isLoading,
    state,
    picked: selected,
    setSelected,
    isInstalled,
    installable,
    installing,
    step,
    action,
    install,
  } = useXrayUpdate({
    open,
    currentVersion,
    node,
    // A node opens on what its "↑" mark offered.
    offerNewest: node !== undefined,
    onInstalled: onClose,
  });
  // On a node the button and the note say what the pick does to what it runs.
  const okText = node ? action : t('common.install');
  const nodeNote = !node || !selected ? null : selected === currentVersion ? (
    <Alert type="success" showIcon title={t('nodes.xray.noteSame')} />
  ) : step === null ? (
    <Alert type="warning" showIcon title={t('xrayUpdates.warning')} />
  ) : step > 0 ? (
    <Alert type="info" showIcon title={t('nodes.xray.noteUpdate', { name: node.name })} />
  ) : (compareXrayTags(selected, MIN_XRAY_TAG) ?? 0) < 0 ? (
    <Alert type="error" showIcon title={t('nodes.xray.noteTooOld', { tag: selected, min: MIN_XRAY_TAG })} />
  ) : (
    <Alert
      type="warning"
      showIcon
      title={t('nodes.xray.noteRollback', { tag: selected, current: currentVersion })}
    />
  );

  const rowLabels = {
    preRelease: t('xrayUpdates.preRelease'),
    stable: t('xrayUpdates.stableLabel'),
    noBuild: t('xrayUpdates.noBuild'),
  };

  // Roving tabindex for the release radiogroup: exactly one row is a Tab
  // stop — the selected one, or the first installable one before anything
  // is selected. Arrow keys (handler on the group below) move within.
  const tabStopTag = releases?.some((r) => r.tag === selected && r.asset_url)
    ? selected
    : (releases?.find((r) => r.asset_url)?.tag ?? null);

  const xraySection = (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      <Segmented<'official' | 'link'>
        block
        value={source}
        onChange={(v) => setSource(v)}
        options={[
          { label: t('xrayUpdates.sourceOfficial'), value: 'official' },
          { label: t('xrayUpdates.sourceLink'), value: 'link' },
        ]}
      />
      {source === 'link' && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
          <Input
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder={t('xrayUpdates.linkPlaceholder')}
            prefix={<LinkOutlined />}
            allowClear
          />
          <Typography.Text type="warning" style={{ fontSize: 12 }}>
            {t('xrayUpdates.linkTrust')}
          </Typography.Text>
        </div>
      )}
      {/* A node says what the pick does under the list, next to the button. */}
      {!node && <Alert type="warning" showIcon title={t('xrayUpdates.warning')} />}
      {/* Was gated on `source === 'link'`, which meant the default
          (official) source had no failure surface at all: a 502 left
          a modal with a warning strip and a dead grey area. The state
          self-gates, so an idle query — link source with nothing typed
          yet — still renders nothing. */}
      <LoadError state={state} fallback={t('xrayUpdates.linkError')} />
      {isLoading && <ReleaseSkeletonList />}
      {!isLoading && releases && (
        <div
          role="radiogroup"
          aria-label={t('xrayUpdates.title')}
          // The rows are hand-rolled radios, so the group supplies
          // the ARIA keyboard contract itself: arrows move between
          // installable rows and select follows focus.
          onKeyDown={(e) => {
            const dir =
              e.key === 'ArrowDown' || e.key === 'ArrowRight'
                ? 1
                : e.key === 'ArrowUp' || e.key === 'ArrowLeft'
                  ? -1
                  : 0;
            if (!dir) return;
            e.preventDefault();
            const radios = [
              ...e.currentTarget.querySelectorAll<HTMLElement>(
                '[role="radio"]:not([aria-disabled="true"])',
              ),
            ];
            if (!radios.length) return;
            const at = radios.indexOf(e.target as HTMLElement);
            const next =
              at === -1
                ? radios[dir > 0 ? 0 : radios.length - 1]
                : radios[(at + dir + radios.length) % radios.length];
            next.focus();
            next.click();
          }}
          style={{ display: 'flex', flexDirection: 'column', gap: 8, width: '100%' }}
        >
          {releases.map((r, idx) => (
            <ReleaseRow
              key={r.tag}
              release={r}
              isCurrent={isInstalled(r.tag)}
              isLatest={idx === 0 && !isInstalled(r.tag)}
              isSelected={r.tag === selected}
              isTabStop={r.tag === tabStopTag}
              onSelect={() => r.asset_url && setSelected(r.tag)}
              published={fmtAgo(r.published_at, i18n.language)}
              labels={rowLabels}
            />
          ))}
        </div>
      )}
      {!isLoading && releases && nodeNote}
    </div>
  );

  return (
    <Modal
      open={open}
      title={node ? t('nodes.xray.title', { name: node.name }) : t('xrayUpdates.title')}
      onCancel={onClose}
      onOk={install}
      okText={okText}
      okButtonProps={{ disabled: !installable, loading: installing }}
      cancelText={t('common.close')}
      width={560}
      centered
      styles={{
        body: {
          maxHeight: 'calc(100vh - 180px)',
          overflowY: 'auto',
          // Reserve space for the scrollbar so it doesn't overlay the right
          // edge of release rows. `paddingRight` keeps the Alert and rows
          // from butting up against the scrollbar gutter.
          scrollbarGutter: 'stable',
          paddingTop: 8,
          paddingRight: 8,
        },
      }}
    >
      {/* Xray + Geofiles are both collapsible; Xray is open by default. The
          geofiles panel takes its server from the scope: a node's are its own. */}
      <ApiScopeContext.Provider value={scope}>
        <Collapse
          defaultActiveKey={['xray']}
          ghost
          className="app-updates-collapse"
          items={[
            {
              key: 'xray',
              label: (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontWeight: 500 }}>
                  <ToolOutlined />
                  Xray
                </span>
              ),
              children: xraySection,
            },
            {
              key: 'geofiles',
              label: (
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: 10, fontWeight: 500 }}>
                  <GlobalOutlined />
                  Geofiles
                </span>
              ),
              children: <GeofilesPanel />,
            },
          ]}
        />
      </ApiScopeContext.Provider>
      <style>{`
        /* Subtle "section" feel for the collapse panels — ghost mode by itself
           looked like floating plain text. Round the row, give it a background
           tint, and let hover bump the tint slightly so it reads as
           interactive. A gap between panels keeps them from touching. */
        .app-updates-collapse .ant-collapse-item {
          margin-bottom: 10px;
        }
        .app-updates-collapse .ant-collapse-item:last-child {
          margin-bottom: 0;
        }
        .app-updates-collapse .ant-collapse-header {
          border-radius: 10px !important;
          padding: 10px 14px !important;
          background-color: rgba(255, 255, 255, 0.025);
          transition: background-color 0.15s ease;
        }
        .app-updates-collapse .ant-collapse-header:hover {
          background-color: rgba(255, 255, 255, 0.05);
        }
        [data-theme="light"] .app-updates-collapse .ant-collapse-header {
          background-color: rgba(0, 0, 0, 0.025);
        }
        [data-theme="light"] .app-updates-collapse .ant-collapse-header:hover {
          background-color: rgba(0, 0, 0, 0.05);
        }
        .app-updates-collapse .ant-collapse-content-box {
          padding: 12px 4px 8px !important;
        }
      `}</style>
    </Modal>
  );
}

interface ReleaseRowProps {
  release: XrayRelease;
  isCurrent: boolean;
  isLatest: boolean;
  isSelected: boolean;
  /** The group's single Tab stop (roving tabindex) — see the radiogroup. */
  isTabStop: boolean;
  onSelect: () => void;
  published: string;
  labels: {
    preRelease: string;
    stable: string;
    noBuild: string;
  };
}

function ReleaseRow({
  release,
  isCurrent,
  isLatest,
  isSelected,
  isTabStop,
  onSelect,
  published,
  labels,
}: ReleaseRowProps) {
  const { token } = theme.useToken();
  const noAsset = !release.asset_url;
  // Per-row meta = channel + size (or "no build") + when it was published.
  const channel = release.prerelease ? labels.preRelease : labels.stable;
  const size = noAsset ? labels.noBuild : fmtSize(release.asset_size);
  const meta = [channel, size, published].filter(Boolean).join(' · ');
  const selected = isSelected && !noAsset;
  // Status shows as the colour of the version pill itself: green = installed,
  // accent = latest, warm amber for the rest (the pre-release channel's hue).
  // installed/latest still stand out, so it's not the old "wall of orange".
  const pillFg = isCurrent
    ? token.colorSuccess
    : isLatest
      ? token.colorPrimary
      : token.colorWarningText;
  const pillBg = isCurrent
    ? `${token.colorSuccess}30`
    : isLatest
      ? `${token.colorPrimary}30`
      : token.colorWarningBg;

  return (
    <div
      onClick={noAsset ? undefined : onSelect}
      role="radio"
      aria-checked={selected}
      aria-disabled={noAsset}
      tabIndex={noAsset ? -1 : isTabStop ? 0 : -1}
      onKeyDown={(e) => {
        if (!noAsset && (e.key === 'Enter' || e.key === ' ')) {
          e.preventDefault();
          onSelect();
        }
      }}
      style={{
        display: 'flex',
        alignItems: 'center',
        gap: 12,
        padding: '12px 15px',
        minHeight: 52,
        borderRadius: 10,
        // Each release is its own raised card. Status lives in the coloured
        // version pill (below). A faint glassy top-highlight lifts every card;
        // the selected one is marked by an accent wash + a thin 1px accent
        // border — no outer halo, which read as too heavy.
        background: selected ? `${token.colorPrimary}14` : token.colorFillQuaternary,
        border: `1px solid ${selected ? token.colorPrimaryBorder : token.colorBorderSecondary}`,
        boxShadow: 'inset 0 1px 0 rgba(255, 255, 255, 0.05)',
        cursor: noAsset ? 'not-allowed' : 'pointer',
        opacity: noAsset ? 0.45 : 1,
        transition: 'border-color 0.15s, background-color 0.15s',
        WebkitTapHighlightColor: 'transparent',
        userSelect: 'none',
      }}
    >
      <span
        style={{
          fontFamily: 'var(--font-mono)',
          fontSize: 14,
          fontWeight: 500,
          color: pillFg,
          background: pillBg,
          borderRadius: 8,
          padding: '3px 10px',
          // Uniform width so the version pills form a tidy column even though
          // the tags differ in length (v26.6.27 vs v26.6.1). Sized to fit a
          // 9-char tag (v26.10.15 — two-digit month + day) with slack.
          minWidth: 96,
          textAlign: 'center',
          whiteSpace: 'nowrap',
          flex: '0 0 auto',
        }}
      >
        {release.tag}
      </span>
      {meta && (
        <Typography.Text
          type="secondary"
          style={{
            flex: 1,
            minWidth: 0,
            fontSize: 12,
            whiteSpace: 'nowrap',
            overflow: 'hidden',
            textOverflow: 'ellipsis',
          }}
        >
          {meta}
        </Typography.Text>
      )}
      {selected ? (
        <CheckOutlined style={{ fontSize: 16, color: token.colorPrimary, flex: '0 0 auto' }} />
      ) : (
        <span style={{ width: 16, flex: '0 0 auto' }} aria-hidden="true" />
      )}
    </div>
  );
}

/**
 * 6 placeholder rows shaped like real release rows, inside the same bordered
 * container — keeps the modal's vertical rhythm steady while GitHub responds,
 * instead of dropping a lonely spinner in the middle.
 */
function ReleaseSkeletonList() {
  const { token } = theme.useToken();
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {Array.from({ length: 6 }).map((_, i) => (
        <div
          key={i}
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
            padding: '12px 15px',
            minHeight: 52,
            borderRadius: 10,
            border: `1px solid ${token.colorBorderSecondary}`,
            background: token.colorFillQuaternary,
          }}
        >
          <SkeletonBlock width={80} height={15} radius={4} delay={i * 0.06} />
          <SkeletonBlock width={120} height={10} radius={4} delay={i * 0.06 + 0.05} />
        </div>
      ))}
    </div>
  );
}

function SkeletonBlock({
  width,
  height,
  radius,
  delay,
}: {
  width: number;
  height: number;
  radius: number | string;
  delay: number;
}) {
  return (
    <span
      className="app-skeleton-block"
      style={{
        display: 'inline-block',
        width,
        height,
        borderRadius: radius,
        animationDelay: `${delay}s`,
      }}
    />
  );
}
