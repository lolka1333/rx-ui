/**
 * Whether the page around a component is the one on screen. Pages stay mounted
 * while hidden (`App.tsx`), under `display: none`, where everything measures
 * 0 wide: a component that lays itself out to a measured width keeps what it
 * had while this is false, and measures again, before the paint, as it turns
 * true. Outside a page (a dialog, a test) it is true.
 */
import { createContext, useContext } from 'react';

export const PageShownContext = createContext(true);

export function usePageShown(): boolean {
  return useContext(PageShownContext);
}
