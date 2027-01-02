import { queryOptions } from '@tanstack/react-query';
import { apiClient } from './client';
import type { ApiScope } from './scope';
import type { GeoPanel } from './types/geofiles';

/** A server's geofiles: where they come from, and what is on its disk. */
export const geofilesQuery = (scope: ApiScope) =>
  queryOptions({
    queryKey: scope.key('geofiles'),
    queryFn: async () => (await apiClient.get<GeoPanel>(`${scope.base}/xray/geofiles`)).data,
  });
