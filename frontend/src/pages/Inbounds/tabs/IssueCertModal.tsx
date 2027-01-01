//! «Generate» on the TLS tab: which certificate to make.
//!
//! Self-signed needs nothing and is checked by its pin; Let's Encrypt needs a
//! domain and a free port 80, and is trusted as is. Either way the result only
//! goes into the form — saving the inbound is what puts it to work.

import { Alert, Button, Input, Modal, Radio, Typography } from 'antd';
import { useMutation } from '@tanstack/react-query';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import { useApiScope } from '@/api/scope';
import type { AcmeIssued, SelfSignedCert } from '@/api/types';

type Kind = 'self' | 'acme';

export type IssuedCert =
  | { kind: 'self'; cert: SelfSignedCert }
  | { kind: 'acme'; issued: AcmeIssued };

/** The panel gives up on an order after four minutes, and says why. */
const ACME_TIMEOUT = 5 * 60_000;

const LETS_ENCRYPT_TERMS = 'https://letsencrypt.org/repository/';

interface IssueCertProps {
  /** The inbound's SNI: the name to issue for. */
  serverName: string;
  /** The form has a certificate already, and this one takes its place. */
  replaces: boolean;
  /** The one in the form is from Let's Encrypt. */
  fromCa: boolean;
  onIssued: (result: IssuedCert) => void;
  onClose: () => void;
}

export function IssueCertModal({ open, ...props }: IssueCertProps & { open: boolean }) {
  const { t } = useTranslation();
  return (
    <Modal
      open={open}
      onCancel={props.onClose}
      title={t('inbounds.tlsIssueTitle')}
      width={480}
      footer={null}
      // Each opening starts from the current SNI, without the last one's error.
      destroyOnHidden
    >
      <IssueCert {...props} />
    </Modal>
  );
}

function IssueCert({ serverName, replaces, fromCa, onIssued, onClose }: IssueCertProps) {
  const { t } = useTranslation();
  const { base, node } = useApiScope();
  const [kind, setKind] = useState<Kind>(fromCa ? 'acme' : 'self');
  const [domain, setDomain] = useState(serverName);
  // Closing the window stops waiting. The panel finishes the order regardless,
  // and the next try finds that certificate ready.
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => request.current?.abort(), []);

  const issue = useMutation({
    mutationFn: async (): Promise<IssuedCert> => {
      const abort = new AbortController();
      request.current = abort;
      if (kind === 'acme') {
        const { data } = await apiClient.post<AcmeIssued>(
          `${base}/acme/issue`,
          { domain: domain.trim() },
          { timeout: ACME_TIMEOUT, signal: abort.signal },
        );
        return { kind, issued: data };
      }
      const { data } = await apiClient.post<SelfSignedCert>(`${base}/keygen/tls-cert`, undefined, {
        params: serverName ? { server_name: serverName } : {},
        signal: abort.signal,
      });
      return { kind, cert: data };
    },
  });
  // Callbacks given here, not to the hook, stay silent once the window is gone.
  const run = () => issue.mutate(undefined, { onSuccess: onIssued });

  const status = (issue.error as { response?: { status?: number } } | null)?.response?.status;
  const error =
    issue.error &&
    (node && kind === 'acme' && status === 404
      ? t('inbounds.tlsAcmeOldNode')
      : (apiErrorMessage(issue.error) ?? t('inbounds.tlsCertGenerateError')));

  const choices: Array<{ value: Kind; title: string; hint: string }> = [
    { value: 'self', title: t('inbounds.tlsIssueSelf'), hint: t('inbounds.tlsIssueSelfHint') },
    { value: 'acme', title: "Let's Encrypt", hint: t('inbounds.tlsIssueAcmeHint') },
  ];

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, paddingTop: 4 }}>
      <Radio.Group
        value={kind}
        disabled={issue.isPending}
        onChange={(e) => {
          setKind(e.target.value as Kind);
          issue.reset();
        }}
        style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
      >
        {choices.map((c) => (
          // The dot belongs to the title, not to the middle of both lines.
          <Radio
            key={c.value}
            value={c.value}
            styles={{ icon: { alignSelf: 'flex-start', marginTop: 3 } }}
          >
            <div>{c.title}</div>
            <Typography.Text type="secondary" style={{ fontSize: 12 }}>
              {c.hint}
            </Typography.Text>
          </Radio>
        ))}
      </Radio.Group>

      {kind === 'acme' && (
        <div>
          <label htmlFor="acme-domain" style={{ display: 'block', marginBottom: 6 }}>
            {t('inbounds.tlsIssueDomain')}
          </label>
          <Input
            id="acme-domain"
            value={domain}
            disabled={issue.isPending}
            placeholder="vpn.example.com"
            inputMode="url"
            autoCapitalize="none"
            spellCheck={false}
            onChange={(e) => setDomain(e.target.value)}
            onPressEnter={(e) => {
              // The window sits inside the inbound's own form.
              e.preventDefault();
              if (domain.trim() && !issue.isPending) run();
            }}
          />
          <Typography.Paragraph type="secondary" style={{ fontSize: 12, margin: '6px 0 0' }}>
            {t('inbounds.tlsIssueDomainHint')}{' '}
            {t('inbounds.tlsIssueTerms')}{' '}
            <Typography.Link
              href={LETS_ENCRYPT_TERMS}
              target="_blank"
              rel="noreferrer"
              style={{ fontSize: 12 }}
            >
              {t('inbounds.tlsIssueTermsLink')}
            </Typography.Link>
            .
          </Typography.Paragraph>
        </div>
      )}

      {/* One Let's Encrypt certificate for another changes nothing for clients. */}
      {replaces && !(fromCa && kind === 'acme') && (
        <Alert type="warning" showIcon title={t('inbounds.tlsCertReplaceWarning')} />
      )}
      {error && <Alert type="error" showIcon title={error} />}

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 8 }}>
        {issue.isPending && kind === 'acme' && (
          <Typography.Text type="secondary" style={{ fontSize: 12, marginRight: 'auto' }}>
            {t('inbounds.tlsIssueWait')}
          </Typography.Text>
        )}
        <Button onClick={onClose}>{t('common.cancel')}</Button>
        <Button
          type="primary"
          loading={issue.isPending}
          disabled={kind === 'acme' && !domain.trim()}
          onClick={run}
        >
          {t('inbounds.tlsIssueRun')}
        </Button>
      </div>
    </div>
  );
}
