// Minimal YAML syntax highlighter for read-only display.
//
// Returns lines of tokens `{ c, t }` (CSS class, text) so templates render them as
// text nodes: no HTML is built from the input. It covers what deployer configs use:
// comments, keys, list markers, quoted and plain scalars, numbers, booleans, null,
// and flow collections. Anything it does not recognise stays a plain value.

const KEY_RE = /^((?:"[^"]*"|'[^']*'|[^\s#'"{}[\],:][^#:]*?))(\s*)(:)(?=\s|$)/;
const NUMBER_RE = /^[-+]?(?:\d[\d_]*(?:\.\d+)?(?:[eE][-+]?\d+)?|0x[\da-fA-F]+|\.inf|\.nan)$/;
const LITERAL_RE = /^(?:true|false|yes|no|on|off|null|~)$/i;

function scalarClass(text) {
  const t = text.trim();
  if (t === "") return "";
  if (t.startsWith('"') || t.startsWith("'")) return "y-str";
  if (NUMBER_RE.test(t)) return "y-num";
  if (LITERAL_RE.test(t)) return "y-lit";
  if (t.startsWith("&") || t.startsWith("*")) return "y-anchor";
  if (t.startsWith("!")) return "y-tag";
  if (t === "|" || t === ">" || /^[|>][-+]?\d*$/.test(t)) return "y-punct";
  return "y-val";
}

// Splits a value into the value itself and a trailing ` # comment` (outside quotes).
function splitComment(text) {
  let quote = null;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#" && (i === 0 || /\s/.test(text[i - 1]))) {
      return [text.slice(0, i), text.slice(i)];
    }
  }
  return [text, ""];
}

// Flow collections (`[a, b]`, `{ k: v }`): punctuation, keys and scalars.
function flowTokens(text, out) {
  const re = /("[^"]*"|'[^']*'|[[\]{},:]|\s+|[^[\]{},:\s][^[\]{},:]*?(?=\s*[[\]{},:]|\s*$))/g;
  let m;
  let last = 0;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) out.push({ c: "y-val", t: text.slice(last, m.index) });
    const tok = m[0];
    if (/^\s+$/.test(tok)) out.push({ c: "", t: tok });
    else if (/^[[\]{},:]$/.test(tok)) out.push({ c: "y-punct", t: tok });
    else {
      const next = text.slice(re.lastIndex).trimStart();
      out.push({ c: next.startsWith(":") ? "y-key" : scalarClass(tok), t: tok });
    }
    last = re.lastIndex;
  }
  if (last < text.length) out.push({ c: "y-val", t: text.slice(last) });
}

function valueTokens(text, out) {
  const [value, comment] = splitComment(text);
  const lead = value.match(/^\s*/)[0];
  const body = value.slice(lead.length);
  const trail = body.match(/\s*$/)[0];
  const core = body.slice(0, body.length - trail.length);
  if (lead) out.push({ c: "", t: lead });
  if (core.startsWith("[") || core.startsWith("{")) flowTokens(core, out);
  else if (core) out.push({ c: scalarClass(core), t: core });
  if (trail) out.push({ c: "", t: trail });
  if (comment) out.push({ c: "y-comment", t: comment });
}

export function highlightYaml(text) {
  return String(text || "")
    .replace(/\n$/, "")
    .split("\n")
    .map((line) => {
      const out = [];
      const indent = line.match(/^\s*/)[0];
      let rest = line.slice(indent.length);
      if (indent) out.push({ c: "", t: indent });
      if (rest.startsWith("#")) {
        out.push({ c: "y-comment", t: rest });
        return out;
      }
      // List markers, possibly nested (`- - a`).
      while (rest.startsWith("- ") || rest === "-") {
        out.push({ c: "y-punct", t: "-" });
        const after = rest.slice(1).match(/^\s*/)[0];
        if (after) out.push({ c: "", t: after });
        rest = rest.slice(1 + after.length);
      }
      const key = rest.match(KEY_RE);
      if (key) {
        out.push({ c: "y-key", t: key[1] });
        if (key[2]) out.push({ c: "", t: key[2] });
        out.push({ c: "y-punct", t: ":" });
        rest = rest.slice(key[0].length);
      }
      if (rest) valueTokens(rest, out);
      // Keep empty lines one line tall.
      if (out.length === 0) out.push({ c: "", t: "" });
      return out;
    });
}
