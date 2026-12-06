// The per-client limiter's address grouping (H-04e item 2). Pure; no I/O. src/auth/rate-limit.ts clientKey hashes
// the string this returns with HUB_LOOKUP_KEY (domain "client"), so no address or prefix is ever stored or logged.
//
// * IPv4 (strict dotted decimal: four parts 0-255, no leading zeros): the address itself, exactly as before H-04e,
//   so an IPv4 client's key is byte-identical to the H-04c/H-04d key.
// * IPv6: parsed canonically (any case, "::" zero compression, an embedded dotted IPv4 in the last 32 bits, a zone
//   id "%..." stripped), then keyed on its first 64 bits only: "v6/" + the four leading 16-bit groups as fixed-width
//   lowercase hex (e.g. "v6/2001:0db8:0000:0001"). Every address in one /64 gives one key and different /64s give
//   different keys; the low 64 bits (interface id, embedded IPv4, zone) never reach the key. One host on IPv6 is
//   usually handed a whole /64, so keying per address would let one client rotate through 2^64 keys.
// * IPv4-mapped IPv6 (::ffff:a.b.c.d, also written ::ffff:XXXX:XXXX): that IPv4 address, so it shares the IPv4 key.
// * Anything else (missing, empty, too long, bracketed, a port, a malformed part, a non-IP string): "unknown", one
//   shared key for every such request (fail closed: it only limits them sooner, and a malformed value can never
//   get a key of its own). Never throws.
// The three forms cannot collide: an IPv4 string is digits and dots, an IPv6 one starts "v6/", the shared one is
// "unknown".

/** The key input for a request without a usable client address: one shared bucket. */
export const UNKNOWN_CLIENT = "unknown";

/** Longest header value considered (a full IPv6 text with embedded IPv4 is 45 characters, plus a short zone id). */
const MAX_LEN = 64;

const IPV4_PART = "(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
const IPV4_RE = new RegExp(`^${IPV4_PART}(?:\\.${IPV4_PART}){3}$`);
const HEX_GROUP_RE = /^[0-9A-Fa-f]{1,4}$/;
const ZONE_RE = /^[0-9A-Za-z._~-]{1,16}$/;

/** Pure: the limiter key input for a CF-Connecting-IP value (see the header). */
export function clientKeyInput(header: string | null): string {
  if (header === null || header.length === 0 || header.length > MAX_LEN) return UNKNOWN_CLIENT;
  if (IPV4_RE.test(header)) return header;
  const groups = parseIpv6(header);
  if (groups === null) return UNKNOWN_CLIENT;
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const [hi = 0, lo = 0] = groups.slice(6);
    return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
  }
  return `v6/${groups.slice(0, 4).map((g) => g.toString(16).padStart(4, "0")).join(":")}`;
}

/** Pure: the eight 16-bit groups of an IPv6 text address (RFC 4291 §2.2), or null if it is not one. */
export function parseIpv6(text: string): number[] | null {
  let addr = text;
  const pct = addr.indexOf("%");
  if (pct !== -1) {
    if (!ZONE_RE.test(addr.slice(pct + 1))) return null;
    addr = addr.slice(0, pct);
  }
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const head = parseGroups(halves[0] ?? "", halves.length === 1);
  if (head === null) return null;
  if (halves.length === 1) return head.length === 8 ? head : null;
  const tail = parseGroups(halves[1] ?? "", true);
  if (tail === null || head.length + tail.length > 7) return null;
  return [...head, ...new Array<number>(8 - head.length - tail.length).fill(0), ...tail];
}

/** Colon-separated hex groups ("" is none); a dotted IPv4 is allowed as the last part when `last` (two groups). */
function parseGroups(part: string, last: boolean): number[] | null {
  if (part === "") return [];
  const parts = part.split(":");
  const out: number[] = [];
  for (const [i, p] of parts.entries()) {
    if (HEX_GROUP_RE.test(p)) {
      out.push(parseInt(p, 16));
    } else if (last && i === parts.length - 1 && IPV4_RE.test(p)) {
      const [a = 0, b = 0, c = 0, d = 0] = p.split(".").map(Number);
      out.push((a << 8) | b, (c << 8) | d);
    } else {
      return null;
    }
  }
  return out;
}
