/** This panel's own xray version: a dialog, or a sheet on a phone. A node's is
 *  in the node's sheet (pages/Nodes/NodeSheet.tsx). */
import { Grid } from 'antd';
import { useTranslation } from 'react-i18next';
import { PhoneSheet, SheetScreens } from './PhoneSheet';
import { useSheetNav } from './sheetNav';
import { useXrayScreens } from './xrayScreens';
import { XrayUpdatesModal } from './XrayUpdatesModal';

interface Props {
  open: boolean;
  onClose: () => void;
  currentVersion: string | null;
  running: boolean;
}

export function XrayUpdates({ open, onClose, currentVersion, running }: Props) {
  const screens = Grid.useBreakpoint();
  if (screens.md) {
    return <XrayUpdatesModal open={open} onClose={onClose} currentVersion={currentVersion} />;
  }
  return (
    <PhoneSheet open={open} onClose={onClose}>
      <PanelXray currentVersion={currentVersion} running={running} onInstalled={onClose} />
    </PhoneSheet>
  );
}

function PanelXray(props: { currentVersion: string | null; running: boolean; onInstalled: () => void }) {
  const { t } = useTranslation();
  const nav = useSheetNav(['xray']);
  const screens = useXrayScreens({ nav, sub: t('xrayUpdates.thisServer'), ...props });
  return <SheetScreens nav={nav} screens={screens} />;
}
