/** `17.01.2038` in Russian, `01/17/2038` in English. */
export function fmtCertDate(unix: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
  }).format(new Date(unix * 1000));
}
