import {
  App,
  Modal,
  Collapse,
  Alert,
  Typography,
  Button,
  Grid,
  Segmented,
  Input,
  theme,
} from 'antd';
import { ToolOutlined, GlobalOutlined, CheckOutlined, LinkOutlined } from '@ant-design/icons';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { finalMaskSupportKey } from '@/api/finalmaskSupport';
import { ApiScopeContext, scopeFor } from '@/api/scope';
import { apiErrorMessage } from '@/api/errors';
import { GeofilesPanel } from '@/components/GeofilesPanel';
import { useLoadState } from '@/api/loadState';
import { LoadError } from '@/components/LoadState';
import { compareXrayTags, MIN_XRAY_TAG } from '@/lib/xrayVersion';
import type { XrayRelease } from '@/api/types';

interface Props {
  open: boolean;
  onClose: () => void;
  currentVersion: string | null;
  /** Install on this node instead, through its API. The release list is the
   *  node's too: which archive fits depends on the platform it runs on. So are
   *  the geofiles below it: the node's lists, their source and their refresh. */
  node?: { id: string; name: string };
}

/** The node answers once it has downloaded the release; the backend gives it
 *  five minutes, this a little longer. */
const NODE_INSTALL_TIMEOUT = 5.5 * 60_000;

function fmtSize(bytes: number | null | undefined): string {
  if (!bytes) return '';
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(1)} MB`;
}

// Relative "published" time (e.g. "3 days ago" / "3 дня назад") via the
// built-in Intl API — no dayjs plugin needed, and it localizes off the active
// i18n language. Picks the largest sensible unit down to minutes.
function fmtAgo(iso: string | null | undefined, locale: string): string {
  if (!iso) return '';
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return '';
  const diffSec = Math.round((then - Date.now()) / 1000);
  const abs = Math.abs(diffSec);
  const rtf = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
  const units: [Intl.RelativeTimeFormatUnit, number][] = [
    ['year', 31_536_000],
    ['month', 2_592_000],
    ['week', 604_800],
    ['day', 86_400],
    ['hour', 3_600],
    ['minute', 60],
  ];
  for (const [unit, secs] of units) {
    if (abs >= secs) return rtf.format(Math.round(diffSec / secs), unit);
  }
  return rtf.format(diffSec, 'second');
}

export function XrayUpdatesModal({ open, onClose, currentVersion, node }: Props) {
  const { t, i18n } = useTranslation();
  const forNode = node !== undefined;
  const base = node ? `/nodes/${node.id}/api` : '';
  const nodeId = node?.id;
  const nodeName = node?.name;
  const scope = useMemo(
    () => scopeFor(nodeId === undefined || nodeName === undefined ? null : { id: nodeId, name: nodeName }),
    [nodeId, nodeName],
  );
  // A node's binary came from wherever it was last installed from — kept per
  // node, so one node on a fork does not mark this panel's as one.
  const installedSrcKey = node ? `xray-installed-src:${node.id}` : 'xray-installed-src';
  const { message } = App.useApp();
  const qc = useQueryClient();
  const screens = Grid.useBreakpoint();
  const isMobile = !screens.sm;
  const [selected, setSelected] = useState<string | null>(null);
  // Release source: the official upstream repo, or a custom one by link (the
  // operator's own fork). Persisted per-browser so the choice survives reload.
  const [source, setSource] = useState<'official' | 'link'>(() =>
    localStorage.getItem('xray-src') === 'link' ? 'link' : 'official',
  );
  const [link, setLink] = useState(() => localStorage.getItem('xray-src-link') ?? '');
  // Debounce the link before it drives the query so typing a repo URL doesn't
  // fire — and 400 — a /releases request on every keystroke.
  const [debouncedLink, setDebouncedLink] = useState(link);
  const repo = source === 'link' ? debouncedLink.trim() : '';
  // Which source the currently-installed binary came from ('official' or a repo
  // link). Lets install disable only for the version installed FROM THIS source
  // — a same-tag build from a different source (custom fork) stays installable.
  const [installedSrc, setInstalledSrc] = useState(
    () => localStorage.getItem(installedSrcKey) ?? 'official',
  );
  // True only when the picker is showing the same source the running binary was
  // installed from — so a tag match means "this exact build is installed" (not
  // just a same-tag build from another source).
  const installedHere = (repo || 'official') === installedSrc;

  const releasesQ = useQuery<XrayRelease[]>({
    // Key by source so official and an empty custom link don't share a cache
    // entry (both have repo=""); switching sources then shows the right list.
    queryKey: [
      'xray-releases',
      ...(node ? ['node', node.id] : []),
      source === 'official' ? 'official' : repo,
    ],
    // Limit to the 6 most recent releases — older versions are rarely the
    // pick, and a shorter list keeps the mobile modal from looking like
    // a wall of releases.
    queryFn: async () =>
      (
        await apiClient.get<XrayRelease[]>(`${base}/xray/releases`, {
          params: { limit: 6, ...(repo ? { repo } : {}) },
          // Through the node: its own answer waits on GitHub too.
          ...(node ? { timeout: 30_000 } : {}),
        })
      ).data,
    // Don't fire for the link source until there's actually a link typed.
    enabled: open && (source === 'official' || repo.length > 0),
    staleTime: 5 * 60_000,
    // A malformed custom link is a 400 — retrying 3× just delays the error.
    retry: false,
  });
  const { data: releases, isLoading } = releasesQ;
  const state = useLoadState([releasesQ]);

  // Debounce the typed link (~400ms) so the release query fires once the
  // operator pauses, not once per keystroke (each partial link would 400).
  useEffect(() => {
    const id = setTimeout(() => setDebouncedLink(link), 400);
    return () => clearTimeout(id);
  }, [link]);

  // A version picked or seeded under one source must not carry over to another —
  // clear the selection whenever the effective source changes.
  useEffect(() => {
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setSelected(null);
  }, [source, repo]);

  useEffect(() => {
    // Deliberate open-triggered seeding of the version picker, not a render
    // cascade — runs once per open while nothing is selected. Only pre-select
    // the running version when the picker shows the source it was installed from.
    if (!open || selected) return;
    // A node opens on the newest stable release above what it runs — what its
    // "↑" mark on the Nodes page offered — so it waits for the list.
    if (forNode) {
      if (!releases) return;
      const newer = releases.find(
        (r) => r.asset_url && !r.prerelease && (compareXrayTags(r.tag, currentVersion) ?? 0) > 0,
      );
      if (newer) {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setSelected(newer.tag);
        return;
      }
    }
    if (installedHere && currentVersion) setSelected(currentVersion);
  }, [open, forNode, releases, installedHere, currentVersion, selected]);

  // Persist the source choice + custom link so they survive a reload. An effect
  // (not the change handlers) guarantees it fires for every state update.
  useEffect(() => {
    localStorage.setItem('xray-src', source);
    localStorage.setItem('xray-src-link', link);
  }, [source, link]);

  const install = useMutation({
    // Install downloads a ~30 MB archive from GitHub, unpacks it, and may
    // restart xray — easily 30-60s on a slow link. Override the 15s global
    // axios timeout for this single call so the request doesn't abort
    // mid-download while the backend keeps working.
    mutationFn: async (vars: { tag: string; repo: string }) =>
      apiClient.post(
        `${base}/xray/install`,
        { tag: vars.tag, ...(vars.repo ? { repo: vars.repo } : {}) },
        { timeout: node ? NODE_INSTALL_TIMEOUT : 5 * 60_000 },
      ),
    onSuccess: (_d, vars) => {
      // Source is pinned in the mutation variables (captured at mutate time),
      // so flipping the picker during the 30-60s install can't record the
      // wrong installed source. Empty repo ≡ official.
      const src = vars.repo || 'official';
      localStorage.setItem(installedSrcKey, src);
      setInstalledSrc(src);
      // Another core, another set of masks.
      void qc.invalidateQueries({ queryKey: finalMaskSupportKey(scopeFor(node ?? null)) });
      if (node) {
        void qc.invalidateQueries({ queryKey: ['nodes'] });
        message.success(t('nodes.xray.installed', { tag: vars.tag, name: node.name }));
      } else {
        void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
        message.success(t('xrayUpdates.installed', { tag: vars.tag }));
      }
      onClose();
    },
    onError: (err: unknown) => {
      message.error(apiErrorMessage(err) ?? t('xrayUpdates.installError'));
    },
  });

  const installable =
    selected !== null &&
    // The version installed from the current source isn't re-installable; a
    // same-tag build from a different source (custom fork over official) is.
    // On a node it is: a reinstall is the one repair there is from here, and
    // what was installed from where is only this browser's guess.
    (forNode || !(installedHere && selected === currentVersion)) &&
    releases?.some((r) => r.tag === selected && r.asset_url);

  const onInstall = () => {
    if (selected) install.mutate({ tag: selected, repo });
  };

  // On a node the button and the note say what the pick does to what it runs.
  const step = !node || !selected ? null : compareXrayTags(selected, currentVersion);
  const okText = !node
    ? t('common.install')
    : selected === currentVersion
      ? t('nodes.xray.reinstall')
      : step === null || !selected
        ? t('common.install')
        : step > 0
          ? t('nodes.xray.update', { tag: selected })
          : t('nodes.xray.rollback', { tag: selected });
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

  // Custom footer so we can stack buttons full-width on phones (taller, easier
  // to tap; the default antd footer right-aligns small buttons).
  const footer = isMobile ? (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      <Button
        type="primary"
        block
        size="large"
        loading={install.isPending}
        disabled={!installable}
        onClick={onInstall}
      >
        {okText}
      </Button>
      <Button block size="large" onClick={onClose}>
        {t('common.close')}
      </Button>
    </div>
  ) : undefined;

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
              isCurrent={installedHere && r.tag === currentVersion}
              isLatest={idx === 0 && !(installedHere && r.tag === currentVersion)}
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
      onOk={onInstall}
      okText={okText}
      okButtonProps={{ disabled: !installable, loading: install.isPending }}
      cancelText={t('common.close')}
      width={isMobile ? '100%' : 560}
      centered={!isMobile}
      // Phone layout: snap to top edge, fill width, square corners — feels
      // like a native bottom-sheet rather than a desktop dialog floating in
      // the middle of a tall viewport.
      style={
        isMobile
          ? { top: 0, maxWidth: '100vw', margin: 0, paddingBottom: 0 }
          : undefined
      }
      styles={{
        body: {
          // On phones leave room for header (56) + footer with stacked
          // buttons (~140) + safe-area. On desktop the footer is shorter and
          // the title is centered higher, ~180px is enough breathing room.
          maxHeight: isMobile ? 'calc(100dvh - 220px)' : 'calc(100vh - 180px)',
          overflowY: 'auto',
          // Reserve space for the scrollbar so it doesn't overlay the right
          // edge of release rows. `paddingRight` keeps the Alert and rows
          // from butting up against the scrollbar gutter.
          scrollbarGutter: 'stable',
          paddingTop: 8,
          paddingRight: 8,
        },
      }}
      wrapClassName={isMobile ? 'app-modal-fullscreen' : undefined}
      footer={footer}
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

        @media (max-width: 575px) {
          /* Snap-to-edge feel for the modal on phones (antd v6 doesn't expose
             a styles.content slot, so we override by wrapper class). Antd 6
             renamed that class from ant-modal-content to ant-modal-container;
             under the old name this rule matched nothing at all. */
          .app-modal-fullscreen .ant-modal-container {
            border-radius: 0 !important;
            min-height: 100dvh;
          }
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
