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
