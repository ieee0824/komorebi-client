// Shared by the browser and TypeScript client. Keep URL boundaries in
// sync with internal/posttext. Only the literal, signed text is measured.
export const maxPostChars = 180;
export const maxPostURLs = 5;
export const maxPostURLBytes = 2048;
export const maxPostWireBytes = 12 * 1024;
const utf8 = new TextEncoder();

export function httpURL(value) {
  if (typeof value !== "string" || !/^https?:\/\/[^/\\?#]/i.test(value) ||
      /[\s\\\x00-\x1f\x7f]|%(?![\da-f]{2})|[\ud800-\udfff]/iu.test(value) ||
      /^https?:\/\/[^/?#]*@/i.test(value)) return null;
  try {
    const url = new URL(value);
    return url.hostname && !url.username && !url.password ? url : null;
  } catch {
    return null;
  }
}

// Keep surrounding prose out of the URL, but preserve balanced parentheses
// in paths and square brackets around IPv6 hosts.
const candidates = /https?:\/\/[^\s<>"'「」『』【】（）［］｛｝《》〈〉。、，！？：；“”‘’…]+/giu;
const opening = {")":"(", "]":"[", "}":"{"};

function urlLabel(value) {
  const balance = {"(":0, "[":0, "{":0};
  let end = 0;
  for (; end < value.length; end++) {
    const c = value[end], pair = opening[c];
    if (pair && balance[pair] === 0) break;
    if (pair) balance[pair]--;
    if (c in balance) balance[c]++;
  }
  while (end && ".,!?:;".includes(value[end-1])) end--;
  return value.slice(0,end);
}

function postURL(label, after) {
  if (/[\p{Bidi_Control}\u200b-\u200f]/u.test(label)) return null;
  // Only link a literal ASCII host that the browser will navigate to as
  // written. URL parsing can decode escapes, convert IDNs and rewrite IPs.
  const authority = /^https?:\/\/(\[[a-f0-9:.]+\]|[a-z0-9.-]+)(?::\d{1,5})?([/?#]|$)/i.exec(label);
  if (!authority) return null;
  const host = authority[1].toLowerCase();
  if (!host.startsWith("[") && host.split(".").some(part =>
    !/^[a-z0-9-]{1,63}$/.test(part) || part.startsWith("-") || part.endsWith("-") || part.startsWith("xn--")
  )) return null;
  // Punctuation may have cut off more of the authority. In particular,
  // browsers also accept 。 as a DNS separator.
  if (!authority[2] && /^[^\s/?#]*[.。．｡@%][^\s\p{Pe}\p{Pf}."']/u.test(after)) return null;
  const url = httpURL(label);
  return url?.hostname === host ? url.href : null;
}

export const hasPostURL = text => /https?:\/\//i.test(text);

export function* postLinks(text) {
  for (const match of text.matchAll(candidates)) {
    const at = match.index;
    if (at && /[a-z0-9_]/i.test(text[at-1])) continue;
    const label = urlLabel(match[0]);
    const href = postURL(label,text.slice(at+label.length));
    if (!href) continue;
    yield {at,label,href};
  }
}

// Check the per-URL limits independently, even for posts shorter than 180
// characters. Separators and punctuation outside links remain ordinary text.
export function measurePost(text) {
  let start=0, characters=0, urls=0, oversized=false;
  if (hasPostURL(text)) {
    for (const {at,label} of postLinks(text)) {
      characters+=Array.from(text.slice(start,at)).length;
      start=at+label.length;
      urls++;
      if (utf8.encode(label).length>maxPostURLBytes) oversized=true;
    }
  }
  characters+=Array.from(text.slice(start)).length;
  const error = urls>maxPostURLs ? "urls" : oversized ? "bytes" :
    characters>maxPostChars ? "length" : /[\ud800-\udfff]/u.test(text) ? "unicode" : null;
  return {characters,urls,error};
}

// Empty bodies are permitted for media and reposts. The caller checks that
// rule because it has the signed event type and attachment information.
export function validPostBody(text) {
  return typeof text==="string" && text.length<=maxPostURLs*maxPostURLBytes+2*maxPostChars &&
    !measurePost(text).error;
}

// Old signed history can contain more than five short URLs, all of which
// used to count toward 180. Never allow this exception when composing.
export function validStoredPostBody(text) {
  if (typeof text!=="string") return false;
  if (text.length<=2*maxPostChars && Array.from(text).length<=maxPostChars)
    return !/[\ud800-\udfff]/u.test(text);
  return validPostBody(text);
}
