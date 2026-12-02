/**
 * Settings → Access → "This panel as a node": the key a main panel uses to
 * manage this one. Issued here, pasted there (Nodes → Add node). The key is
 * shown exactly once — the backend keeps only its hash — so the modal that
 * shows it is the one chance to copy it. Outside the access form on purpose:
 * issuing and revoking act at once, there is nothing to save.
 */
import { Alert, App, Button, Modal, Popconfirm, Space, Tag, Typography } from 'antd';
import { KeyOutlined } from '@ant-design/icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import type { IssuedNodeKey, NodeKeyStatus } from '@/api/types';
import { FieldGroup, FieldLabel } from './fields';

export function NodeKeyGroup() {
  const { t } = useTranslation();
  const { message } = App.useApp();
  const qc = useQueryClient();
  const [shown, setShown] = useState<string | null>(null);

  const statusQ = useQuery({
    queryKey: ['node-key'],
    queryFn: async () => (await apiClient.get<NodeKeyStatus>('/node-key')).data,
  });
  const issued = statusQ.data?.issued ?? false;

  const issue = useMutation({
    mutationFn: async () => (await apiClient.post<IssuedNodeKey>('/node-key')).data,
    onSuccess: (r) => {
      setShown(r.key);
      void qc.invalidateQueries({ queryKey: ['node-key'] });
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });
  const revoke = useMutation({
    mutationFn: async () => apiClient.delete('/node-key'),
    onSuccess: () => {
      message.success(t('settings.nodeKeyRevoked'));
      void qc.invalidateQueries({ queryKey: ['node-key'] });
    },
    onError: (err: unknown) => message.error(apiErrorMessage(err) ?? t('common.error')),
  });

  return (
    <FieldGroup title={t('settings.nodeGroup')}>
      <div className="app-settings-plaque">
        <FieldLabel title={t('settings.nodeKey')} desc={t('settings.nodeKeyHint')} />
        <div className="app-settings-plaque-control">
          {statusQ.data &&
            (issued ? (
              <Space wrap>
                <Tag color="success" style={{ marginInlineEnd: 0 }}>
                  {t('settings.nodeKeyIssued')}
                </Tag>
                <Popconfirm
                  title={t('settings.nodeKeyReissueConfirm')}
                  okText={t('settings.nodeKeyReissue')}
                  cancelText={t('common.cancel')}
                  onConfirm={() => issue.mutate()}
                >
                  <Button loading={issue.isPending}>{t('settings.nodeKeyReissue')}</Button>
                </Popconfirm>
                <Popconfirm
                  title={t('settings.nodeKeyRevokeConfirm')}
                  okType="danger"
                  okText={t('settings.nodeKeyRevoke')}
                  cancelText={t('common.cancel')}
                  onConfirm={() => revoke.mutate()}
                >
                  <Button danger loading={revoke.isPending}>
                    {t('settings.nodeKeyRevoke')}
                  </Button>
                </Popconfirm>
              </Space>
            ) : (
              <Button icon={<KeyOutlined />} loading={issue.isPending} onClick={() => issue.mutate()}>
                {t('settings.nodeKeyIssue')}
              </Button>
            ))}
        </div>
      </div>

      <Modal
        open={shown !== null}
        title={t('settings.nodeKeyShownTitle')}
        onCancel={() => setShown(null)}
        footer={<Button type="primary" onClick={() => setShown(null)}>{t('common.done')}</Button>}
        destroyOnHidden
      >
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14, paddingTop: 8 }}>
          <Typography.Paragraph
            copyable={{ text: shown ?? '' }}
            style={{
              fontFamily: 'var(--font-mono)',
              fontSize: 13,
              wordBreak: 'break-all',
              margin: 0,
              padding: '10px 14px',
              borderRadius: 10,
              background: 'var(--surface-2)',
              border: '1px solid var(--border)',
            }}
          >
            {shown}
          </Typography.Paragraph>
          <Alert type="warning" showIcon title={t('settings.nodeKeyShownWarning')} />
          <Typography.Text type="secondary">{t('settings.nodeKeyShownNext')}</Typography.Text>
        </div>
      </Modal>
    </FieldGroup>
  );
}
