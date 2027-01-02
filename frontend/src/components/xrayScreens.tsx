import { useQueryClient } from '@tanstack/react-query';
import { useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { geofilesQuery } from '@/api/geofiles';
import { ApiScopeContext, type ScopeNode } from '@/api/scope';
import { GeofilesPanel } from '@/components/GeofilesPanel';
import type { SheetScreen } from '@/components/PhoneSheet';
import type { SheetNav } from '@/components/sheetNav';
import { XrayInstall, XraySourcePick, XrayVersions } from './XrayUpdateScreens';
import { useXrayUpdate } from './xrayUpdate';

/** The screens of an xray version for any phone sheet: `xray` itself, and what
 *  opens from it. */
export function useXrayScreens({
  nav,
  node,
  currentVersion,
  running,
  sub,
  onInstalled,
}: {
  nav: SheetNav;
  node?: ScopeNode;
  currentVersion: string | null;
  running: boolean;
  /** Under the title: whose xray it is. */
  sub: string;
  onInstalled: () => void;
}): SheetScreen[] {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const open = nav.seen('xray');
  const update = useXrayUpdate({ open, currentVersion, node, offerNewest: true, onInstalled });
  const { scope } = update;
  // Ready by the time it is opened, or it would slide in empty.
  useEffect(() => {
    if (open) void qc.prefetchQuery(geofilesQuery(scope));
  }, [open, qc, scope]);
  return [
    {
      key: 'xray',
      title: 'Xray',
      sub,
      body: (
        <XrayVersions
          update={update}
          onSource={() => nav.show('source')}
          onGeofiles={() => nav.show('geofiles')}
        />
      ),
      foot: <XrayInstall update={update} running={running} />,
    },
    {
      key: 'source',
      title: t('xrayUpdates.source'),
      sub: 'Xray',
      body: <XraySourcePick update={update} />,
    },
    {
      key: 'geofiles',
      title: 'Geofiles',
      sub,
      body: (
        <ApiScopeContext value={scope}>
          <GeofilesPanel />
        </ApiScopeContext>
      ),
    },
  ];
}
