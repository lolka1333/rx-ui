//! Marks an inbound or outbound whose mask the installed core does not have.
//! The panel keeps those out of the core, which would crash on the mask, so the
//! row looks enabled while nothing behind it runs.

import { Tag, Tooltip } from 'antd';
import { WarningOutlined } from '@ant-design/icons';
import { useTranslation } from 'react-i18next';
import { useMaskMissing } from '@/api/finalmaskSupport';
import type { ScopeNode } from '@/api/scope';
import type { FinalMask } from '@/api/types';

export function MaskMissingTag({
  kind,
  node,
}: {
  kind: FinalMask['kind'];
  /** The node the row lives on; null for this panel. */
  node: ScopeNode | null;
}) {
  const { t } = useTranslation();
  if (!useMaskMissing(kind, node)) return null;
  return (
    <Tooltip title={t('inbounds.finalmaskMissingHint', { kind })}>
      <Tag color="error" icon={<WarningOutlined />}>
        {kind}
      </Tag>
    </Tooltip>
  );
}
