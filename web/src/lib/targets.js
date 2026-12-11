// Delivery targets: types, the form model and its config, shared by the
// Targets page and the deploy modal's Targets step (ad-hoc targets).

export const TARGET_TYPES = {
  ssh: { name: "SSH", desc: "Runs a pinned command on a host over SSH" },
  compose: { name: "Docker Compose", desc: "Pulls and restarts a Compose project by digest" },
  s3: { name: "AWS S3 + CloudFront", desc: "Syncs a static site and invalidates the CDN" },
  kubernetes: { name: "Kubernetes", desc: "Sets the workload image with kubectl" },
  helm: { name: "Helm", desc: "Atomic, digest-pinned chart upgrade" },
  webhook: { name: "Webhook", desc: "Sends a signed JSON POST to a URL" },
  script: { name: "Local script", desc: "Runs a fixed command on the DeployMatic host" },
};

export const TYPE_LIST = Object.entries(TARGET_TYPES).map(([id, t]) => ({ id, ...t }));

// Canned ACLs the S3 target accepts; "" sends none.
export const S3_ACLS = [
  { id: "", label: "None (recommended)" },
  { id: "private", label: "private" },
  { id: "public-read", label: "public-read" },
  { id: "bucket-owner-full-control", label: "bucket-owner-full-control" },
];

export const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;

/** A blank form with every type's defaults. */
export const newTargetForm = (kind = "ssh") => ({
  kind,
  name: "",
  sshKeyName: "",
  sshHost: "",
  sshUser: "deploy",
  sshPort: "22",
  sshCommand: "deploy-compose, app",
  composeDir: "/srv/app",
  s3Bucket: "",
  s3Prefix: "",
  s3Region: "eu-west-1",
  s3Cloudfront: "",
  s3CacheControl: "",
  s3NoCache: "*.html, *.htm",
  s3Acl: "",
  k8sNamespace: "prod",
  k8sWorkload: "deployment/app",
  k8sContainer: "app",
  helmRelease: "",
  helmNamespace: "prod",
  helmChart: "",
  helmSetImage: "image.repository",
  helmSetDigest: "image.digest",
  webhookUrl: "",
  webhookSecret: "",
  scriptCommand: "/usr/local/bin/deploy",
});

const words = (v) => (Array.isArray(v) ? v.join(", ") : "");
const list = (v) =>
  String(v || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

/** The form for an existing target, for editing. */
export const formFromTarget = (t) => {
  const f = newTargetForm(t.kind);
  const c = t.config || {};
  f.name = t.name;
  if (t.kind === "ssh") {
    f.sshHost = c.host || "";
    f.sshUser = c.user || "deploy";
    f.sshPort = String(c.port || 22);
    f.sshCommand = words(c.command);
    f.sshKeyName = t.ssh_key_name || "";
  } else if (t.kind === "compose") {
    f.composeDir = c.project_dir || "";
  } else if (t.kind === "s3") {
    f.s3Bucket = c.bucket || "";
    f.s3Prefix = c.prefix || "";
    f.s3Region = c.region || "";
    f.s3Cloudfront = c.cloudfront_distribution_id || "";
    f.s3CacheControl = c.cache_control || "";
    f.s3NoCache = Array.isArray(c.no_cache) ? c.no_cache.join(", ") : "*.html, *.htm";
    f.s3Acl = c.acl || "";
  } else if (t.kind === "kubernetes") {
    f.k8sNamespace = c.namespace || "";
    f.k8sWorkload = c.workload || "";
    f.k8sContainer = c.container || "";
  } else if (t.kind === "helm") {
    f.helmRelease = c.release || "";
    f.helmNamespace = c.namespace || "";
    f.helmChart = c.chart || "";
    f.helmSetImage = c.set_image || "image.repository";
    f.helmSetDigest = c.set_digest || "image.digest";
  } else if (t.kind === "webhook") {
    f.webhookUrl = c.url || "";
    f.webhookSecret = c.secret_ref || "";
  } else {
    f.scriptCommand = words(c.command);
  }
  return f;
};

/** The `config` object the targets API stores for this form. */
export const buildConfig = (f) => {
  switch (f.kind) {
    case "ssh":
      return {
        host: f.sshHost.trim(),
        user: f.sshUser.trim(),
        port: Number(f.sshPort) || 22,
        command: list(f.sshCommand),
      };
    case "compose":
      return { project_dir: f.composeDir.trim() };
    case "s3":
      return {
        bucket: f.s3Bucket.trim(),
        prefix: f.s3Prefix.trim(),
        region: f.s3Region.trim(),
        cloudfront_distribution_id: f.s3Cloudfront.trim() || null,
        cache_control: f.s3CacheControl.trim() || null,
        no_cache: list(f.s3NoCache),
        acl: f.s3Acl || null,
      };
    case "kubernetes":
      return {
        namespace: f.k8sNamespace.trim(),
        workload: f.k8sWorkload.trim(),
        container: f.k8sContainer.trim(),
      };
    case "helm":
      return {
        release: f.helmRelease.trim(),
        namespace: f.helmNamespace.trim(),
        chart: f.helmChart.trim(),
        set_image: f.helmSetImage.trim(),
        set_digest: f.helmSetDigest.trim(),
      };
    case "webhook":
      return f.webhookSecret
        ? { url: f.webhookUrl.trim(), secret_ref: f.webhookSecret }
        : { url: f.webhookUrl.trim() };
    default:
      return { command: list(f.scriptCommand) };
  }
};

/** The request body for POST /api/admin/targets. */
export const targetPayload = (f, targets, editing = false) => ({
  name: editing ? f.name : f.name.trim() || autoTargetName(f, targets),
  kind: f.kind,
  config: buildConfig(f),
  ssh_key_name: f.kind === "ssh" && f.sshKeyName ? f.sshKeyName : null,
});

export const nameInvalid = (f, editing = false) =>
  !editing && f.name.trim() !== "" && !NAME_RE.test(f.name.trim());

// A target's id derives from its type and main field, so nobody has to invent
// one: lowercase [a-z0-9-], at most 48 chars, unique among `targets`.
const slugPart = (v) =>
  String(v || "")
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, "")
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

const lastSegment = (v) => String(v || "").split("/").filter(Boolean).pop() || "";

export const autoTargetName = (f, targets = []) => {
  const main = {
    ssh: f.sshHost,
    compose: lastSegment(f.composeDir),
    s3: f.s3Bucket,
    kubernetes: `${f.k8sNamespace}-${lastSegment(f.k8sWorkload)}`,
    helm: `${f.helmNamespace}-${f.helmRelease}`,
    webhook: (() => {
      try {
        return new URL(f.webhookUrl.trim()).hostname;
      } catch {
        return f.webhookUrl;
      }
    })(),
    script: lastSegment(f.scriptCommand.split(",")[0]),
  }[f.kind];
  const base = [f.kind === "kubernetes" ? "k8s" : f.kind, slugPart(main)]
    .filter(Boolean)
    .join("-")
    .slice(0, 44)
    .replace(/-+$/, "");
  const taken = new Set(targets.map((t) => t.name));
  let slug = base;
  for (let n = 2; taken.has(slug); n += 1) slug = `${base}-${n}`;
  return slug;
};

/** One-line endpoint of a stored target (or of { kind, config }). */
export const summarizeTarget = (t) => {
  const c = t.config || {};
  if (t.kind === "ssh") return `${c.user || "deploy"}@${c.host || "?"}:${c.port || 22}`;
  if (t.kind === "compose") return c.project_dir || "—";
  if (t.kind === "s3") return `s3://${c.bucket || "?"}/${c.prefix || ""}`;
  if (t.kind === "kubernetes") return `${c.namespace || "default"} / ${c.workload || "?"}`;
  if (t.kind === "helm") return `${c.namespace || "default"} / ${c.release || "?"}`;
  if (t.kind === "webhook") return c.url || "—";
  return Array.isArray(c.command) ? c.command.join(" ") : "—";
};
