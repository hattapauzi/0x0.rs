// The staff API's answers as src/http/staff/*.rs writes them. Times are RFC 3339.

export type Role = 'admin' | 'moderator';

export interface Me {
  account_id: string;
  name: string;
  role: Role;
  csrf_token: string;
  expires_at: string;
  version: string;
}

/** `POST /sessions`. */
export type Login = Omit<Me, 'version'>;

export interface Account {
  id: string;
  name: string;
  role: Role;
  enabled: boolean;
}

export interface AccountList {
  accounts: Account[];
  next_after: string | null;
}

export interface Token {
  id: string;
  name: string;
  scope: string;
  created_by: string;
  created_at: string;
  revoked_at: string | null;
  revoked_by: string | null;
}

export interface IssuedToken extends Token {
  token: string;
}

export interface TokenList {
  tokens: Token[];
  next_after: string | null;
}

export interface Network {
  id: string;
  network: string;
  reason: string;
  created_by: string;
  created_at: string;
  expires_at: string | null;
}

export interface NetworkList {
  networks: Network[];
  next_after: string | null;
}

/** A link; also the answer to `GET /files?link=`. */
export interface Alias {
  subject: string;
  content_subject: string;
  id: string;
  extension: string;
  canonical_name: string;
  state: string;
  restricted: boolean;
  expires_at: string | null;
  /** `<type>/<code>`; older and imported links have none. */
  short: string | null;
}

export interface NetworkLinks {
  network_id: string;
  links: (Omit<Alias, 'short'> & { created_at: string })[];
}

export interface Unchecked {
  check: string;
  failure: string;
  retry_at: string | null;
}

export interface BlockInfo {
  kind: string;
  source: string;
  created_at: string;
}

export interface FileSummary {
  subject: string;
  name: string | null;
  stored_since: string | null;
  size: number | null;
  kind: string | null;
  /** The extension of the name, in lower case. */
  type: string | null;
  /** What the content is, when the name says something else. */
  really: string | null;
  blocked: boolean;
  stored: boolean;
  hold_until: string | null;
  link_count: number;
  restriction_count: number;
  nsfw_score: number | null;
  unchecked: Unchecked[];
  block: BlockInfo | null;
}

export interface FileList {
  files: FileSummary[];
  next_after: string | null;
}

/** `POST /files/search`: the best matches, and whether there are others. */
export interface FoundFiles {
  files: FileSummary[];
  more: boolean;
}

export interface Attribution {
  client_ip: string;
  created_at: string;
  disclosure_until: string;
}

export interface Link extends Alias {
  attribution: Attribution | null;
}

export interface Restriction {
  id: string;
  scope: string;
  source: string;
  kind: string;
  link_subject: string | null;
  reason: string;
  created_at: string;
}

export interface Malware {
  detection: string;
  detected_at: string;
  deletes_at: string | null;
}

export interface ScanFailure {
  failure: string;
  retry_at: string | null;
}

export interface Nsfw {
  score: number | null;
  threshold: number | null;
  over_threshold_when_scored_ms: number[] | null;
  model: string | null;
  allowed_at: string | null;
  failure: string | null;
  retry_at: string | null;
}

export interface FileDetail extends FileSummary {
  links: Link[];
  restrictions: Restriction[];
  malware: Malware | null;
  scan_failure: ScanFailure | null;
  clean_at: string | null;
  nsfw: Nsfw | null;
  next_after: string | null;
}

export interface AuditEvent {
  seq: number;
  occurred_at: string;
  actor_kind: string;
  actor_id: string | null;
  actor_name: string | null;
  subject_id: string;
  action: string;
  reason: string;
}

export interface AuditList {
  events: AuditEvent[];
  next_before: number | null;
}

export interface Impact {
  confirmation: string;
  expires_at: string;
  affected: {
    targets: string[];
    aliases: Alias[];
    alias_count: number;
    more: boolean;
  };
  scope: string;
  reversible: boolean;
  permanent: boolean;
  rename_bypass: boolean;
  irreversible: string[];
  deadlines: {
    hold_until: string | null;
    content: { subject: string; hold_until: string | null }[];
  };
  future_uploads: string;
  requires_bulk_consent: boolean;
}

export interface Outcome {
  subject_id: string;
  restriction_id: string | null;
  link_restricted: boolean | null;
  digest_blocked: boolean;
  hold_until: string | null;
  visible_links_remaining: boolean;
}

export interface ApplyResult {
  results: Outcome[];
  /** Left out unless the action was a purge. */
  purge_status?: 'pending' | 'complete';
}

/** `GET /purges/{subject}` and its retry. */
export interface Purge {
  subject: string;
  status: 'pending' | 'complete';
  initiated_at: string;
  completed_at: string | null;
}

export interface PreviewPicture {
  at_ms: number;
  background: 'white' | 'black' | null;
  width: number;
  height: number;
  /** Base64. */
  jpeg: string;
}

export type Preview =
  | { kind: 'pictures'; complete: boolean; pictures: PreviewPicture[] }
  | { kind: 'text'; truncated: boolean; text: string };

export interface MalwareCoverage {
  revision: number;
  virus: boolean;
  rescan_days: number;
  clean: number;
  never_scanned: number;
  overdue: number;
  too_large: number;
  failing: number;
  infected: number;
  late: boolean;
}

export interface NsfwCoverage {
  revision: number;
  mode: string;
  threshold: number;
  frame_seconds: number;
  max_frames: number;
  max_bytes: number;
  scored: number;
  flagged: number;
  allowed: number;
  never_scored: number;
  not_checkable: number;
  failing: number;
  failing_here: number;
  blocked: number;
  late: boolean;
}

export interface Job {
  kind: string;
  last_success: string | null;
  running: boolean;
  waiting_since: string | null;
  last_failure: { at: string; failure: string } | null;
}

export interface Status {
  version: string;
  counted_at: string;
  healthy: boolean | null;
  malware: MalwareCoverage | null;
  nsfw: NsfwCoverage | null;
  lists: { flagged: number | null; unchecked: number | null; blocked: number | null };
  storage: { files: number; bytes: number } | null;
  jobs: Job[] | null;
  components: { name: string; state: 'ok' | 'failed' | 'off' | 'unknown'; detail: string | null }[];
  settings: { name: string; value: string }[];
}
