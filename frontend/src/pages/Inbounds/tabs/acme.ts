//! Asking the panel for a Let's Encrypt certificate: from the «Generate» window
//! and from the certificate's own card.

import type { TFunction } from 'i18next';
import { apiClient } from '@/api/client';
import { apiErrorMessage } from '@/api/errors';
import type { AcmeIssued, AcmeIssueRequest } from '@/api/types';

export const ACME_CERTS_KEY = ['acme-certs'] as const;

/** The panel gives up on an order after four minutes, and says why. */
const TIMEOUT = 5 * 60_000;

export const issueAcme = async (base: string, request: AcmeIssueRequest, signal?: AbortSignal) =>
  (await apiClient.post<AcmeIssued>(`${base}/acme/issue`, request, { timeout: TIMEOUT, signal }))
    .data;

export function acmeErrorText(error: unknown, onNode: boolean, t: TFunction): string {
  const status = (error as { response?: { status?: number } }).response?.status;
  return onNode && status === 404
    ? t('inbounds.tlsAcmeOldNode')
    : (apiErrorMessage(error) ?? t('inbounds.tlsCertGenerateError'));
}
