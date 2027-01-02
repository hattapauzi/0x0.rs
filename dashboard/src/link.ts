/** The link name in a public URL, or bare as `<id><ext>` or `<type>/<code>`, read as `link_name` in src/staff_client.rs does. */
export function parseLink(text: string): string | null {
  const given = text.trim();
  // `new URL` cannot tell a bare `?` or `#` from none.
  if (/[?#]/.test(given)) return null;
  let name = given;
  if (given.includes('://')) {
    let url: URL;
    try {
      url = new URL(given);
    } catch {
      return null;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    name = url.pathname.slice(1);
  }
  const long = /^[0-9a-f]{64}(\.[0-9A-Za-z._-]{0,8})?$/;
  const short = /^[^/]+\/[0-9A-Za-z][0-9A-Za-z_-]{9}[0-9A-Za-z]$/;
  return long.test(name) || short.test(name) ? name : null;
}
