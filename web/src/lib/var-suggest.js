// Template-variable suggestions for inputs that accept Stage 1 variables
// ({{version}}, {{tag}}, …): typing "{{" lists them, filtered by what follows.

export const TEMPLATE_VARS = [
  { name: "version", desc: "Version being deployed" },
  { name: "tag", desc: "Git tag (release and tag triggers)" },
  { name: "branch", desc: "Branch (push triggers)" },
  { name: "sha", desc: "Full commit SHA" },
  { name: "short_sha", desc: "First 7 characters of the SHA" },
  { name: "repo", desc: "owner/repo that triggered the deploy" },
].map((v) => ({ ...v, token: `{{${v.name}}}` }));

/**
 * The open "{{" the caret is in, if any: { start, partial } where `start` is
 * the index of "{{" and `partial` what was typed after it.
 */
export const openVarAt = (value, caret) => {
  const before = value.slice(0, caret);
  const start = before.lastIndexOf("{{");
  if (start < 0) return null;
  const partial = before.slice(start + 2);
  if (partial.includes("}") || /\s/.test(partial)) return null;
  return { start, partial };
};

/** Variables matching the open "{{" at the caret (empty when there is none). */
export const varMatches = (value, caret) => {
  const open = openVarAt(value, caret);
  if (!open) return [];
  const q = open.partial.toLowerCase();
  const prefixed = TEMPLATE_VARS.filter((v) => v.name.startsWith(q));
  return prefixed.length > 0 ? prefixed : TEMPLATE_VARS.filter((v) => v.name.includes(q));
};

/**
 * Replaces the open "{{partial" at the caret (and a "}}" right after it, if
 * any) with the variable's token. Returns the new value and caret.
 */
export const insertVar = (value, caret, name) => {
  const open = openVarAt(value, caret);
  if (!open) return { value, caret };
  let end = caret;
  const rest = value.slice(caret);
  const word = /^[a-z_]*\}{0,2}/.exec(rest);
  if (word) end += word[0].length;
  const token = `{{${name}}}`;
  return {
    value: value.slice(0, open.start) + token + value.slice(end),
    caret: open.start + token.length,
  };
};
