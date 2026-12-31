/** The link name in a public URL or bare `<id><ext>`, read as `link_name` in src/staff_client.rs does. */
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
  return /^[0-9a-f]{64}(\.[0-9A-Za-z._-]{0,8})?$/.test(name) ? name : null;
}
