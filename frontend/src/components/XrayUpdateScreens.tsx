/** The xray version on a phone: what the sheet's screens hold. Put together in
 *  xrayScreens.tsx. */
import { Button, Input } from 'antd';
import { LinkOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import { LoadError } from '@/components/LoadState';
import { SheetPick, SheetRow } from '@/components/PhoneSheet';
import { compareXrayTags, MIN_XRAY_TAG } from '@/lib/xrayVersion';
import { fmtAgo, fmtSize, type XrayUpdate } from './xrayUpdate';

export function XrayVersions({
  update,
  onSource,
  onGeofiles,
}: {
  update: XrayUpdate;
  onSource: () => void;
  onGeofiles: () => void;
}) {
  const { t, i18n } = useTranslation();
  const { source, repo, releases, isLoading, state, picked, installing, newest, isInstalled } = update;
  return (
    <>
      {source === 'link' && !repo && <p className="app-sheet-note">{t('xrayUpdates.linkEmpty')}</p>}
      <LoadError state={state} fallback={t('xrayUpdates.linkError')} />
      {isLoading && (
        <div className="app-sheet-group" aria-hidden>
          {Array.from({ length: 6 }, (_, i) => (
            <div key={i} className="app-sheet-row is-pick">
              <span className="app-sheet-pick-text">
                <span className="app-sheet-pick-name">
                  <span className="app-skeleton-block" style={{ width: 84, height: 14, borderRadius: 4, animationDelay: `${i * 0.06}s` }} />
                </span>
                <span className="app-sheet-sub">
                  <span className="app-skeleton-block" style={{ display: 'inline-block', width: 150, height: 10, borderRadius: 4, animationDelay: `${i * 0.06 + 0.05}s` }} />
                </span>
              </span>
            </div>
          ))}
        </div>
      )}
      {!isLoading && releases?.length === 0 && (
        <p className="app-sheet-note">{t('xrayUpdates.noReleases')}</p>
      )}
      {!isLoading && releases && releases.length > 0 && (
        <div className="app-sheet-group" role="radiogroup" aria-label={t('xrayUpdates.title')}>
          {releases.map((r) => (
            <SheetPick
              key={r.tag}
              label={r.tag}
              badge={
                isInstalled(r.tag) ? (
                  <span className="app-sheet-badge is-ok">{t('xrayUpdates.badgeInstalled')}</span>
                ) : (
                  r.tag === newest && (
                    <span className="app-sheet-badge is-new">{t('xrayUpdates.badgeNew')}</span>
                  )
                )
              }
              sub={[
                r.prerelease && t('xrayUpdates.preRelease'),
                r.asset_url ? fmtSize(r.asset_size) : t('xrayUpdates.noBuild'),
                fmtAgo(r.published_at, i18n.language),
              ]
                .filter(Boolean)
                .join(' · ')}
              checked={r.tag === picked && !!r.asset_url}
              // Under an install the pick is the one being installed.
              disabled={!r.asset_url || (installing && r.tag !== picked)}
              onPick={() => update.setSelected(r.tag)}
            />
          ))}
        </div>
      )}
      <div className="app-sheet-group">
        <SheetRow
          label={t('xrayUpdates.source')}
          value={
            <span className="app-sheet-row-text">
              {source === 'link' ? repo || t('xrayUpdates.sourceLink') : t('xrayUpdates.sourceOfficial')}
            </span>
          }
          onClick={onSource}
        />
        <SheetRow label="Geofiles" value="" onClick={onGeofiles} />
      </div>
    </>
  );
}

/** What the pick will do, and the button that does it. */
export function XrayInstall({
  update,
  running,
}: {
  update: XrayUpdate;
  /** It is started again after an install only if it ran before it. */
  running: boolean;
}) {
  const { t } = useTranslation();
  const { picked, step, installing, installable, action, install } = update;
  const tooOld = picked !== null && (compareXrayTags(picked, MIN_XRAY_TAG) ?? 0) < 0;
  const note = installing
    ? t('xrayUpdates.noteInstalling')
    : !installable
      ? null
      : tooOld
        ? t('xrayUpdates.noteTooOld', { tag: picked, min: MIN_XRAY_TAG })
        : [
            step !== null && step < 0 && t('xrayUpdates.noteOlder'),
            running ? t('xrayUpdates.noteRestart') : t('xrayUpdates.noteStopped'),
          ]
            .filter(Boolean)
            .join(' ');
  return (
    <>
      <p
        className={`app-sheet-note is-above${tooOld && !installing ? ' is-danger' : ''}`}
        aria-live="polite"
      >
        {note}
      </p>
      <Button
        type="primary"
        block
        className="app-sheet-go"
        loading={installing}
        disabled={!installable}
        onClick={install}
      >
        {action}
      </Button>
    </>
  );
}

/** Where the releases come from: upstream, or a build of one's own by link. */
export function XraySourcePick({ update }: { update: XrayUpdate }) {
  const { t } = useTranslation();
  const { source, setSource, link, setLink, state, installing } = update;
  return (
    <>
      <div className="app-sheet-group" role="radiogroup" aria-label={t('xrayUpdates.source')}>
        <SheetPick
          label={t('xrayUpdates.sourceOfficial')}
          sub="XTLS/Xray-core"
          checked={source === 'official'}
          disabled={installing && source !== 'official'}
          onPick={() => setSource('official')}
        />
        <SheetPick
          label={t('xrayUpdates.sourceLink')}
          checked={source === 'link'}
          disabled={installing && source !== 'link'}
          onPick={() => setSource('link')}
        />
      </div>
      {source === 'link' && (
        <>
          <Input
            className="app-sheet-field"
            value={link}
            onChange={(e) => setLink(e.target.value)}
            placeholder={t('xrayUpdates.linkPlaceholder')}
            aria-label={t('xrayUpdates.sourceLink')}
            prefix={<LinkOutlined />}
            disabled={installing}
            inputMode="url"
            autoComplete="off"
            autoCapitalize="off"
            autoCorrect="off"
            spellCheck={false}
            allowClear
          />
          <LoadError state={state} fallback={t('xrayUpdates.linkError')} />
          <p className="app-sheet-note is-warning">{t('xrayUpdates.linkTrust')}</p>
        </>
      )}
    </>
  );
}
