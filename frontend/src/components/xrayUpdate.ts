/** Picking and installing an xray version: what the dialog (XrayUpdatesModal.tsx)
 *  and the phone sheet (XrayUpdateScreens.tsx) have in common. */
import { App } from 'antd';
import { useMutation, useMutationState, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { finalMaskSupportKey } from '@/api/finalmaskSupport';
import { useLoadState } from '@/api/loadState';
import { scopeFor, type ScopeNode } from '@/api/scope';
import type { XrayRelease } from '@/api/types';
import { compareXrayTags } from '@/lib/xrayVersion';

/** The node answers once it has downloaded the release; the backend gives it
 *  five minutes, this a little longer. */
const NODE_INSTALL_TIMEOUT = 5.5 * 60_000;

export function fmtSize(bytes: number | null | undefined): string {
  if (!bytes) return '';
  const mb = bytes / (1024 * 1024);
  return `${mb.toFixed(1)} MB`;
}

// Relative "published" time (e.g. "3 days ago" / "3 дня назад") via the
// built-in Intl API — no dayjs plugin needed, and it localizes off the active
// i18n language. Picks the largest sensible unit down to minutes.
export function fmtAgo(iso: string | null | undefined, locale: string): string {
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

export type XraySource = 'official' | 'link';
export type XrayUpdate = ReturnType<typeof useXrayUpdate>;

export function useXrayUpdate({
  open,
  currentVersion,
  node,
  offerNewest,
  onInstalled,
}: {
  open: boolean;
  currentVersion: string | null;
  /** Install on this node instead, through its API. The release list is the
   *  node's too: which archive fits depends on the platform it runs on. */
  node?: ScopeNode;
  /** Open on the newest stable release above the running one, and let the
   *  running one be installed again. */
  offerNewest: boolean;
  /** Not called once what asked for it is gone: closed, or opened anew. */
  onInstalled: () => void;
}) {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const nodeId = node?.id;
  const nodeName = node?.name;
  const scope = useMemo(
    () => scopeFor(nodeId === undefined || nodeName === undefined ? null : { id: nodeId, name: nodeName }),
    [nodeId, nodeName],
  );
  // A node's binary came from wherever it was last installed from — kept per
  // node, so one node on a fork does not mark this panel's as one.
  const installedSrcKey = node ? `xray-installed-src:${node.id}` : 'xray-installed-src';
  const [selected, setSelected] = useState<string | null>(null);
  // Release source: the official upstream repo, or a custom one by link (the
  // operator's own fork). Persisted per-browser so the choice survives reload.
  const [source, setSource] = useState<XraySource>(() =>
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
    // pick, and a shorter list keeps a phone from showing a wall of releases.
    queryFn: async () =>
      (
        await apiClient.get<XrayRelease[]>(`${scope.base}/xray/releases`, {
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

  /** What the "↑" mark on the Nodes page offers; with no xray there yet, the
   *  latest. */
  const newest =
    releases?.find(
      (r) =>
        r.asset_url &&
        !r.prerelease &&
        (currentVersion === null || (compareXrayTags(r.tag, currentVersion) ?? 0) > 0),
    )?.tag ?? null;

  useEffect(() => {
    // Deliberate open-triggered seeding of the version picker, not a render
    // cascade — runs once per open while nothing is selected. Only pre-select
    // the running version when the picker shows the source it was installed from.
    if (!open || selected) return;
    // The newest waits for the list.
    if (offerNewest) {
      if (!releases) return;
      if (newest) {
        // eslint-disable-next-line react-hooks/set-state-in-effect
        setSelected(newest);
        return;
      }
    }
    if (installedHere && currentVersion) setSelected(currentVersion);
  }, [open, offerNewest, releases, newest, installedHere, currentVersion, selected]);

  // Persist the source choice + custom link so they survive a reload. An effect
  // (not the change handlers) guarantees it fires for every state update.
  useEffect(() => {
    localStorage.setItem('xray-src', source);
    localStorage.setItem('xray-src-link', link);
  }, [source, link]);

  // An install outlives what started it. Told after that, it would close
  // whatever has been opened in its place.
  const alive = useRef(false);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  const installKey = ['xray-install', node?.id ?? 'panel'];
  const install = useMutation({
    mutationKey: installKey,
    // Install downloads a ~30 MB archive from GitHub, unpacks it, and may
    // restart xray — easily 30-60s on a slow link. Override the 15s global
    // axios timeout for this single call so the request doesn't abort
    // mid-download while the backend keeps working.
    mutationFn: async (vars: { tag: string; repo: string }) =>
      apiClient.post(
        `${scope.base}/xray/install`,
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
      void qc.invalidateQueries({ queryKey: finalMaskSupportKey(scope) });
      if (node) {
        void qc.invalidateQueries({ queryKey: ['nodes'] });
        message.success(t('nodes.xray.installed', { tag: vars.tag, name: node.name }));
      } else {
        void qc.invalidateQueries({ queryKey: ['dashboard-overview'] });
        message.success(t('xrayUpdates.installed', { tag: vars.tag }));
      }
      if (alive.current) onInstalled();
    },
    onError: (err: unknown) => {
      message.error(apiErrorMessage(err) ?? t('xrayUpdates.installError'));
    },
  });
  // Closed and opened again in the middle of it, this is still that install, and
  // the pick is what it installs.
  const [busy] = useMutationState({
    filters: { mutationKey: installKey, status: 'pending' },
    select: (m) => (m.state.variables as { tag: string } | undefined)?.tag ?? null,
  });
  const installing = busy !== undefined;
  const picked = busy ?? selected;

  const installable =
    picked !== null &&
    // The version installed from the current source isn't re-installable; a
    // same-tag build from a different source (custom fork over official) is.
    // Under `offerNewest` it is: on a node a reinstall is the one repair there
    // is from here, and what was installed from where is only this browser's
    // guess.
    (offerNewest || !(installedHere && picked === currentVersion)) &&
    (releases?.some((r) => r.tag === picked && r.asset_url) ?? false);

  // What the pick does to what runs now: above 0 an update, below a rollback.
  const step = picked ? compareXrayTags(picked, currentVersion) : null;
  const action =
    picked === null
      ? t('common.install')
      : picked === currentVersion
        ? t('nodes.xray.reinstall')
        : step === null
          ? t('common.install')
          : step > 0
            ? t('nodes.xray.update', { tag: picked })
            : t('nodes.xray.rollback', { tag: picked });

  return {
    scope,
    source,
    setSource,
    link,
    setLink,
    /** The link's `owner/name`, once it drives the list. */
    repo: repo.replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '').replace(/(\.git)?\/*$/, ''),
    releases,
    isLoading,
    state,
    picked,
    setSelected,
    newest,
    isInstalled: (tag: string) => installedHere && tag === currentVersion,
    installable,
    installing,
    step,
    action,
    install: () => {
      if (picked && !installing) install.mutate({ tag: picked, repo });
    },
  };
}
