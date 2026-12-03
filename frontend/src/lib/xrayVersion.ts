/** Xray release tags, compared the way the backend reads them
 *  (`xray::control::parse_xray_version`). */

/** The oldest core the panel speaks to — `xray::control::MIN_XRAY_VERSION`:
 *  an older one numbers its settings differently and builds the wrong ones. */
export const MIN_XRAY_TAG = 'v26.11.9';

/** `"v26.11.9"` → `[26, 11, 9]`; `null` for anything that is not three numbers,
 *  which covers a custom build with its own version string. */
function parse(tag: string | null | undefined): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(tag?.trim() ?? '');
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/** Negative when `a` is older than `b`, positive when newer, 0 when the same;
 *  `null` when either is not a plain version. */
export function compareXrayTags(
  a: string | null | undefined,
  b: string | null | undefined,
): number | null {
  const x = parse(a);
  const y = parse(b);
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) {
    if (x[i] !== y[i]) return x[i] - y[i];
  }
  return 0;
}
