export function fmtTime(secs) {
  if (!secs) return "—";
  const d = new Date(secs * 1000);
  return d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

export function shortDigest(digest) {
  if (!digest) return "—";
  return digest.length > 19 ? digest.slice(0, 19) + "…" : digest;
}

export function statusBadgeClass(status) {
  switch (status) {
    case "succeeded":
      return "badge ok";
    case "failed":
      return "badge err";
    case "running":
      return "badge run";
    case "queued":
      return "badge queued";
    case "canceled":
      return "badge muted";
    default:
      return "badge";
  }
}

export function roleBadgeClass(role) {
  switch (role) {
    case "owner":
      return "badge owner";
    case "admin":
      return "badge admin";
    default:
      return "badge member";
  }
}

// "2 min ago" style label used in tables; pair it with fmtTime() as a title.
export function relTime(secs) {
  if (!secs) return "—";
  const elapsed = Math.max(0, Math.floor(Date.now() / 1000) - secs);
  if (elapsed < 60) return "just now";
  if (elapsed < 3600) return `${Math.floor(elapsed / 60)} min ago`;
  if (elapsed < 86400) return `${Math.floor(elapsed / 3600)} h ago`;
  if (elapsed < 30 * 86400) return `${Math.floor(elapsed / 86400)} d ago`;
  return fmtTime(secs).slice(0, 10);
}
