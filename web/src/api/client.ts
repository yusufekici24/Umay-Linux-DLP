import axios from 'axios'

const BASE = import.meta.env.VITE_API_URL ?? ''

export const api = axios.create({
  baseURL: BASE,
  headers: { 'Content-Type': 'application/json' },
})

// Access token yalnızca bellekte (JS değişkeni) tutulur: XSS localStorage'tan kalıcı token
// çalamaz, ve Authorization başlığıyla gittiği için CSRF yüzeyi yoktur. Sayfa yenilenince
// HttpOnly refresh cookie'siyle yeniden alınır (restoreSession). Rol/ekran listesi yalnızca
// UI ipucudur; yetki kararı sunucudadır.
let accessToken: string | null = null

export const hasAccessToken = () => accessToken !== null

// Eski sürümün localStorage'daki token'ları: açılışta silinir (refresh, geçiş için bir kez gövdede gönderilir).
const legacyRefresh = localStorage.getItem('dlp_refresh')
localStorage.removeItem('dlp_token')
localStorage.removeItem('dlp_refresh')

api.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`
  return config
})

const SESSION_KEYS = ['dlp_role', 'dlp_screens', 'dlp_user']

function endSession() {
  accessToken = null
  SESSION_KEYS.forEach((k) => localStorage.removeItem(k))
  window.location.href = '/login'
}

// Eşzamanlı 401'lerde tek bir refresh çağrısı (refresh token tek kullanımlık).
let refreshing: Promise<string> | null = null
let legacyBody: string | null = legacyRefresh

function refreshAccessToken(): Promise<string> {
  if (!refreshing) {
    // Interceptor'sız çıplak axios: refresh'in kendi 401'i döngü yaratmasın. Refresh token cookie'dedir.
    const body = legacyBody ? { refresh_token: legacyBody } : {}
    legacyBody = null
    refreshing = axios.post<{ access_token: string }>(`${BASE}/api/v1/auth/refresh`, body)
      .then(({ data }) => {
        accessToken = data.access_token
        return data.access_token
      })
      .finally(() => { refreshing = null })
  }
  return refreshing
}

// Sayfa açılışında bellekteki token yoksa refresh cookie'siyle oturumu geri kurar (başarısızsa false).
export async function restoreSession(): Promise<boolean> {
  if (accessToken) return true
  try {
    await refreshAccessToken()
    return true
  } catch {
    return false
  }
}

api.interceptors.response.use(
  (r) => r,
  async (err) => {
    const cfg = err.config as (typeof err.config & { _retried?: boolean }) | undefined
    const isAuthCall = cfg?.url?.includes('/api/v1/auth/')
    if (err.response?.status === 401 && cfg && !cfg._retried && !isAuthCall) {
      cfg._retried = true
      try {
        const token = await refreshAccessToken()
        cfg.headers.Authorization = `Bearer ${token}`
        return api(cfg)
      } catch {
        endSession()
      }
    } else if (err.response?.status === 401 && !isAuthCall) {
      endSession()
    }
    // Yetkisiz mutasyonda kullanıcıya sessiz kalma: sunucu mesajını göster.
    if (err.response?.status === 403 && err.config?.method !== 'get') {
      window.alert(err.response?.data?.message ?? 'Bu işlem için yetkiniz yok')
    }
    return Promise.reject(err)
  },
)

export interface Agent {
  id: string
  hostname: string
  ip_address: string
  cert_serial: string
  hardware_id: string
  os_version: string
  agent_version: string
  status: 'active' | 'inactive' | 'blocked' | 'revoked' | 'pending_approval' | 'enrolled'
  group_id: number | null
  group?: AgentGroup | null
  last_seen: string
  created_at: string
}

export interface AgentGroup {
  id: number
  name: string
  description: string
  agent_count?: number
}

export interface AgentDetail {
  agent: Agent
  total_events: number
  critical_events: number
  events_by_type: Array<{ type: string; count: number }>
}

export interface DLPEvent {
  id: string
  agent_id: string
  type: string
  severity: 'info' | 'warning' | 'critical'
  details: Record<string, string>
  timestamp: string
  created_at: string
}

export interface Alert {
  id: string
  event_id: string
  event?: DLPEvent
  severity: string
  acknowledged: boolean
  acknowledged_by: string
  acknowledged_at: string | null
  status: 'open' | 'investigating' | 'resolved' | 'false_positive'
  assigned_to: string
  resolution: string
  resolved_by: string
  resolved_at: string | null
  created_at: string
}

export interface PolicyExclusion {
  type: 'path' | 'pattern' | 'process'
  value: string
  label?: string
}

export interface Policy {
  id: number
  name: string
  agent_id?: string | null
  group_id?: number | null
  rules: PolicyRule[]
  exclusions?: PolicyExclusion[]
  enabled: boolean
  version: number
  updated_by: string
  created_at: string
  updated_at: string
}

export interface PolicyRule {
  id: string
  type: string
  pattern: string
  action: 'log' | 'alert' | 'block' | 'notify' | 'justify'
  description?: string
  category?: string
  builder?: { blocks: import('../lib/policyBlocks').ConditionBlock[] }
}

export interface RuleReportRow {
  rule_description: string
  count: number
}

export interface User {
  id: string
  username: string
  email: string
  role: 'admin' | 'analyst' | 'viewer'
  active: boolean
  mfa_enabled?: boolean
  created_at: string
}

export interface AppSetting {
  key: string
  value: string
  encrypted: boolean
}

export interface DashboardData {
  summary: {
    total_agents: number
    active_agents: number
    total_events: number
    total_alerts: number
    open_alerts: number
    critical_events: number
    server_version: string
    generated_at: string
  }
  hourly_trend: Array<{ hour: string; count: number }>
  type_distribution: Array<{ type: string; count: number }>
  top_agents: Array<{ agent_id: string; hostname: string; count: number }>
  recent_alerts: Alert[]
}

export interface SearchResult {
  results: Array<Record<string, unknown>>
  count: number
  from: number
  size: number
}

export interface ComplianceReport {
  period: { from: string; to: string }
  kvkk_sensitive_events: number
  total_alerts: number
  acknowledged_alerts: number
  alert_ack_rate_pct: string
  avg_response_time_min: string
  active_agents: number
  total_agents: number
  agent_coverage_pct: string
  iso27001: Record<string, string>
}

// Giriş yanıtı: ya token çifti ya da MFA adımı (mfa_required + mfa_ticket).
export interface LoginResult {
  access_token?: string
  role?: string
  auth_method?: string
  mfa_required?: boolean
  mfa_ticket?: string
  mfa_setup_required?: boolean
  recovery_codes?: string[]
}

// Access token'ı belleğe alır (refresh cookie'yi sunucu kurar); giriş, MFA, parola/MFA değişikliği sonrası.
export function storeSession(d: LoginResult) {
  if (d.access_token) accessToken = d.access_token
  if (d.role) localStorage.setItem('dlp_role', d.role)
}

export const authAPI = {
  mfa: (ticket: string, code: string) => api.post<LoginResult>('/api/v1/auth/mfa', { ticket, code }),
  
  
  login: async (username: string, password: string) => {
    const { encryptCredentials } = await import('./crypto')
    const enc = await encryptCredentials(username, password)
    const body = enc ? { enc } : { username, password }
    return api.post<LoginResult>(
      '/api/v1/auth/login', body)
  },
  // Sunucuda access+refresh jti'lerini iptal eder; hata olsa da çıkış yerelde yapılır.
  logout: () => api.post('/api/v1/auth/logout'),
  // SSE için 30 sn geçerli tek kullanımlık bilet (access token URL'ye konmaz).
  streamTicket: () => api.post<{ ticket: string }>('/api/v1/events/stream-ticket'),
}

export const agentsAPI = {
  list: (groupId?: number) => api.get<Agent[]>('/api/v1/agents', { params: groupId ? { group_id: groupId } : {} }),
  get: (id: string) => api.get<AgentDetail>(`/api/v1/agents/${id}`),
  delete: (id: string) => api.delete(`/api/v1/agents/${id}`),
  assignGroup: (id: string, groupId: number | null) =>
    api.patch(`/api/v1/agents/${id}/group`, { group_id: groupId }),
  
  restart: (id: string) => api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/restart`),
  reload:  (id: string) => api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/reload`),
  shutdown:(id: string) => api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/shutdown`),
  update:  (id: string, body: { download_url: string; expected_sha256: string; target_version?: string }) =>
    api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/update`, body),
  reportHealth: (id: string) => api.post(`/api/v1/agents/${id}/report-health`),
  restartAll: () => api.post<{ command_id: string; connected_count: number; delivered_count: number }>('/api/v1/agents/restart-all'),
  getHealth: (id: string) => api.get(`/api/v1/agents/${id}/health`),
  // Aynı hardware_id başka sertifikayla gelen kaydı onayla
  approve:  (id: string) => api.post<{ status: string; agent_id: string }>(`/api/v1/agents/${id}/approve`),
  // Sertifika iptal (CRL)
  revoke:   (id: string, reason: string) => api.post<{ status: string; serial: string }>(`/api/v1/agents/${id}/revoke`, { reason }),
  unrevoke: (id: string) => api.post<{ status: string }>(`/api/v1/agents/${id}/unrevoke`),
  listRevoked: () => api.get<RevokedCert[]>('/api/v1/agents/revoked'),
  // Karantina yönetimi
  quarantineList: (id: string) => api.get<QuarantineItem[]>(`/api/v1/agents/${id}/quarantine`),
  quarantineRestore: (id: string, stored: string) =>
    api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/quarantine/restore`, { stored }),
  quarantineDelete: (id: string, stored: string) =>
    api.post<{ command_id: string; delivered: boolean; message: string }>(`/api/v1/agents/${id}/quarantine/delete`, { stored }),
}

export interface QuarantineItem {
  quarantine_id: string
  original_path: string
  match_types: string
  rule_id: string
  event_type: string
  quarantined_at: string
}

export interface RevokedCert {
  serial: string
  agent_id: string
  hostname: string
  reason: string
  revoked_by: string
  revoked_at: string
}

export const systemHealthAPI = {
  detailed: () => api.get<SystemHealth>('/api/v1/health/detailed'),
}

export interface SystemHealth {
  status: 'ok' | 'degraded' | 'unhealthy'
  version: string
  build_commit?: string
  uptime_seconds: number
  checks: Record<string, { status: string; latency_ms?: number; error?: string; detail?: string }>
  agents: { total: number; active: number; blocked: number; connected: number }
  runtime: {
    go_version: string; goroutines: number; num_cpu: number
    heap_alloc_mb: number; heap_sys_mb: number; gc_runs: number
  }
  checked_at: string
}

export const performanceAPI = {
  report: () => api.get<PerformanceReport>('/api/v1/performance'),
}

export type AssessmentLevel = 'ok' | 'info' | 'warn' | 'critical'

export interface Assessment {
  id: string
  level: AssessmentLevel
  area: 'pipeline' | 'opensearch' | 'postgres' | 'redis' | 'mimari'
  title: string
  finding: string
  action: string
  metric?: string
}

export interface PerfSample {
  t: string
  queue_depth: number
  dead_letter: number
  processed_total: number
  failed_total: number
  processed_per_sec: number
  failed_per_sec: number
  os_reachable: boolean
  os_index_per_sec: number
  os_index_latency_ms: number
  os_query_per_sec: number
  os_query_latency_ms: number
  os_heap_pct: number
  os_cpu_pct: number
  os_write_queue: number
  os_write_rejected: number
  os_docs: number
  os_store_bytes: number
  os_shard_fill_pct: number
}

export interface OSNodeStat {
  name: string
  roles: string[] | null
  cpu_percent: number
  load_1m: number
  heap_used_bytes: number
  heap_max_bytes: number
  heap_used_percent: number
  old_gc_count: number
  old_gc_time_ms: number
  disk_total_bytes: number
  disk_free_bytes: number
  disk_used_percent: number
  watermark: 'ok' | 'low' | 'high' | 'flood'
  index_current: number
  segments: number
  write_queue: number
  write_active: number
  write_rejected: number
  search_queue: number
  search_active: number
  search_rejected: number
}

export interface PerformanceReport {
  generated_at: string
  verdict: AssessmentLevel
  sample_interval_seconds: number
  history_span_seconds: number
  ingest: {
    events_5m: number; events_1h: number; events_24h: number
    eps_5m: number; eps_1h: number; eps_24h: number
    events_per_agent_day: number; active_agents: number
    oldest_event_at?: string
  }
  pipeline: {
    workers: number; queue_depth: number; dead_letter: number
    processed_total: number; failed_total: number; retried_total: number
    dead_letter_total: number; indexed_total: number; index_failed_total: number
    index_retried_total: number; index_recovered_total: number
    index_dead_total: number; index_dropped_total: number
    index_retry_depth: number; index_dead_depth: number
    throughput_now: number; throughput_avg_1h: number; throughput_peak_1h: number
    queue_slope_per_sec: number; backlog_eta_sec: number; uptime_seconds: number
  }
  opensearch: {
    enabled: boolean; reachable: boolean; error?: string; sampled_at?: string
    index_name: string
    cluster: {
      name: string; status: string; nodes: number; data_nodes: number
      active_primary_shards: number; active_shards: number; relocating_shards: number
      initializing_shards: number; unassigned_shards: number
      active_shards_percent: number; pending_tasks: number; task_max_waiting_ms: number
    }
    index: {
      name: string; exists: boolean; health: string; status: string
      primary_shards: number; replicas: number; docs: number; docs_deleted: number
      store_bytes: number; primary_store_bytes: number; segments: number
      index_total: number; index_time_ms: number; index_failed: number
      query_total: number; query_time_ms: number; merge_current: number; refresh_time_ms: number
    }
    shard: {
      shard_count: number; bytes_per_shard: number; docs_per_shard: number
      bytes_per_doc: number; size_percent: number; docs_percent: number
      fill_percent: number; verdict: 'ok' | 'watch' | 'critical'
    }
    nodes: OSNodeStat[] | null
    index_per_sec: number; index_latency_ms: number
    query_per_sec: number; query_latency_ms: number; index_peak_1h: number
    load_level: string
    days_to_shard_full: number
    drift: {
      pg_events: number; pg_exact: boolean; os_docs: number; delta: number
      missing_in_os: number; stale_in_os: number; coverage_pct: number; retention_days: number
    }
    limits: {
      shard_size_soft_limit_bytes: number; shard_doc_limit: number
      watermark_high: number; watermark_flood: number
    }
  }
  postgres: {
    database_bytes: number; events_bytes: number; alerts_bytes: number
    events_rows: number; events_rows_exact: boolean; alerts_rows: number
    cache_hit_pct: number; connections: number; max_connections: number
    pool_open: number; pool_in_use: number; pool_idle: number; pool_wait_count: number
    bytes_per_event: number
  }
  redis: {
    available: boolean; used_memory_bytes: number; max_memory_bytes: number
    fragmentation_ratio: number; connected_clients: number; ops_per_sec: number
    keyspace_hits: number; keyspace_misses: number; hit_rate_pct: number
    evicted_keys: number; blocked_clients: number; maxmemory_policy?: string
  }
  server_goroutines: number
  history: PerfSample[] | null
  assessments: Assessment[]
}

export const eventsAPI = {
  list: (params?: Record<string, string>) =>
    api.get<DLPEvent[]>('/api/v1/events', { params }),
  // Toplam sayı X-Total-Count header'ından okunur (gövde düz dizi kalır)
  listPaged: (params?: Record<string, string>) =>
    api.get<DLPEvent[]>('/api/v1/events', { params }).then((r) => ({
      items: r.data,
      total: Number(r.headers['x-total-count'] ?? r.data.length),
    })),
  deadLetter: () =>
    api.get<{ available: boolean; depth: number }>('/api/v1/events/dead-letter'),
  requeueDeadLetter: () =>
    api.post<{ requeued: number }>('/api/v1/events/dead-letter/requeue'),
  requeueIndexDeadLetter: () =>
    api.post<{ requeued: number }>('/api/v1/events/index-dead-letter/requeue'),
  exportCSV: (from: string, to: string, ruleDescription?: string) =>
    api.get('/api/v1/reports/events/export', {
      params: { format: 'csv', from, to, ...(ruleDescription ? { rule_description: ruleDescription } : {}) },
      responseType: 'blob',
    }),
}

export type AlertStatus = 'open' | 'investigating' | 'resolved' | 'false_positive'

export interface AlertComment {
  id: number
  alert_id: string
  author: string
  body: string
  created_at: string
}

export const alertsAPI = {
  list: (params?: Record<string, string>) =>
    api.get<Alert[]>('/api/v1/alerts', { params }),
  acknowledge: (id: string) =>
    api.post<Alert>(`/api/v1/alerts/${id}/acknowledge`),
  updateTriage: (id: string, data: { status?: AlertStatus; assigned_to?: string; resolution?: string }) =>
    api.patch<Alert>(`/api/v1/alerts/${id}/triage`, data),
  listComments: (id: string) =>
    api.get<AlertComment[]>(`/api/v1/alerts/${id}/comments`),
  addComment: (id: string, body: string) =>
    api.post<AlertComment>(`/api/v1/alerts/${id}/comments`, { body }),
  sendEmail: (id: string, recipients?: string[]) =>
    api.post(`/api/v1/alerts/${id}/email`, recipients?.length ? { recipients } : {}),
  exportCSV: (from: string, to: string) =>
    api.get('/api/v1/reports/alerts/export', { params: { format: 'csv', from, to }, responseType: 'blob' }),
}

// ── Kullanıcı risk skoru ──────────────────────────────────────────────
export interface RiskUser {
  user: string
  score: number
  total_events: number
  critical_events: number
  blocked_events: number
  distinct_agents: number
  last_seen: string
  level: 'low' | 'medium' | 'high' | 'critical'
}

export const riskAPI = {
  users: (params?: Record<string, string>) =>
    api.get<{ period: { from: string; to: string }; users: RiskUser[] }>('/api/v1/reports/user-risk', { params }),
}

// ── Doküman parmak izi ────────────────────────────────────────────────
export interface Fingerprint {
  id: number
  name: string
  category: string
  hash: string
  chunk_count: number
  size_bytes: number
  filename: string
  created_by: string
  created_at: string
}

export const fingerprintAPI = {
  list: () => api.get<Fingerprint[]>('/api/v1/fingerprints'),
  create: (file: File, name: string, category: string) => {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('name', name)
    fd.append('category', category)
    return api.post<Fingerprint>('/api/v1/fingerprints', fd, {
      headers: { 'Content-Type': 'multipart/form-data' },
    })
  },
  delete: (id: number) => api.delete(`/api/v1/fingerprints/${id}`),
}

// ── Aşamalı (canary) güncelleme ───────────────────────────────────────
export interface Rollout {
  id: number
  target_version: string
  group_id: number | null
  status: 'canary' | 'soaking' | 'promoting' | 'completed' | 'failed' | 'aborted'
  canary_percent: number
  soak_minutes: number
  total_agents: number
  canary_count: number
  promoted_count: number
  status_reason: string
  created_by: string
  canary_at: string | null
  promoted_at: string | null
  created_at: string
}

export const rolloutAPI = {
  list: () => api.get<Rollout[]>('/api/v1/rollouts'),
  create: (data: {
    target_version: string; download_url: string; expected_sha256: string
    signature: string; group_id?: number | null; canary_percent: number; soak_minutes: number
  }) => api.post('/api/v1/rollouts', data),
  promote: (id: number) => api.post(`/api/v1/rollouts/${id}/promote`),
  abort: (id: number) => api.post(`/api/v1/rollouts/${id}/abort`),
}

export interface MeResponse {
  user_id: string
  username: string
  role: string
  screens: string[]
  mfa_enabled?: boolean
  auth_source?: string
  mfa_setup_required?: boolean
}

export const meAPI = {
  get: () => api.get<MeResponse>('/api/v1/me'),
  mfaSetup: () => api.post<{ secret: string; uri: string }>('/api/v1/me/mfa/setup'),
  mfaEnable: (code: string) => api.post<LoginResult>('/api/v1/me/mfa/enable', { code }),
  mfaDisable: (password: string, code: string) => api.post<LoginResult>('/api/v1/me/mfa/disable', { password, code }),
  changePassword: (old_password: string, new_password: string) =>
    api.post<LoginResult>('/api/v1/me/password', { old_password, new_password }),
}

export interface RBACRole {
  name: string
  description: string
  screens: string[]
  system: boolean
  user_count: number
}

export interface RBACRolesResponse {
  managed_screens: Array<{ key: string; label: string }>
  admin_only_screens: string[]
  roles: RBACRole[]
}

export const rbacAPI = {
  listRoles: () => api.get<RBACRolesResponse>('/api/v1/rbac/roles'),
  createRole: (data: { name: string; description: string; screens: string[] }) =>
    api.post<{ status: string }>('/api/v1/rbac/roles', data),
  updateRole: (name: string, data: { description: string; screens: string[] }) =>
    api.put<{ status: string }>(`/api/v1/rbac/roles/${name}`, data),
  deleteRole: (name: string) => api.delete(`/api/v1/rbac/roles/${name}`),
}

export const kerberosAPI = {
  
  login: () => api.get<LoginResult>(
    '/api/v1/auth/kerberos', { withCredentials: true }),
  status: () => api.get<{ keytab_loaded: boolean; ready: boolean; source: string }>('/api/v1/auth/kerberos/status'),
  uploadKeytab: (keytabB64: string) =>
    api.post<{ status: string; message: string }>('/api/v1/auth/kerberos/keytab', { keytab_b64: keytabB64 }),
}

export const notifyAPI = {
  testEmail: () => api.post<{ status: string; message: string }>('/api/v1/notify/test-email'),
  testWebhook: () => api.post<{ status: string; message: string }>('/api/v1/notify/test-webhook'),
}

export const groupsAPI = {
  list: () => api.get<AgentGroup[]>('/api/v1/groups'),
  create: (data: { name: string; description: string }) => api.post<AgentGroup>('/api/v1/groups', data),
  update: (id: number, data: { name: string; description: string }) => api.put<AgentGroup>(`/api/v1/groups/${id}`, data),
  delete: (id: number) => api.delete(`/api/v1/groups/${id}`),
  
  bulkAssign: (groupId: number, agentIds: string[]) =>
    api.post<{ status: string; affected: number }>(`/api/v1/groups/${groupId}/agents`, { agent_ids: agentIds }),
  
  restart: (groupId: number) =>
    api.post<{ command_id: string; total_count: number; delivered_count: number; message: string }>(`/api/v1/groups/${groupId}/restart`),
  update_agents: (groupId: number, body: { download_url: string; expected_sha256: string; target_version?: string }) =>
    api.post<{ command_id: string; total_count: number; delivered_count: number; message: string }>(`/api/v1/groups/${groupId}/update`, body),
}

export const policiesAPI = {
  list: () => api.get<Policy[]>('/api/v1/policies'),
  create: (data: Partial<Policy>) => api.post<Policy>('/api/v1/policies', data),
  update: (id: number, data: Partial<Policy>) => api.put<Policy>(`/api/v1/policies/${id}`, data),
  delete: (id: number) => api.delete(`/api/v1/policies/${id}`),
}

export const usersAPI = {
  list: () => api.get<User[]>('/api/v1/users'),
  create: (data: { username: string; email: string; password: string; role: string }) =>
    api.post<User>('/api/v1/users', data),
  update: (id: string, data: Partial<User & { password: string }>) =>
    api.patch<User>(`/api/v1/users/${id}`, data),
  delete: (id: string) => api.delete(`/api/v1/users/${id}`),
  mfaReset: (id: string) => api.post(`/api/v1/users/${id}/mfa/reset`),
}

export const settingsAPI = {
  list: () => api.get<AppSetting[]>('/api/v1/settings'),
  update: (data: Record<string, string>) => api.patch('/api/v1/settings', data),
}

export const ldapAPI = {
  test: () => api.post('/api/v1/ldap/test'),
  searchUsers: (q: string) => api.get<Array<{ Username: string; Email: string; DisplayName: string }>>('/api/v1/ldap/users', { params: { q } }),
  importUser: (username: string, role: string) => api.post('/api/v1/ldap/import', { username, role }),
}

export const reportsAPI = {
  dashboard: () => api.get<DashboardData>('/api/v1/reports/dashboard'),
  compliance: (from?: string, to?: string) =>
    api.get<ComplianceReport>('/api/v1/reports/compliance', { params: { from, to } }),
  eventSummary: (from?: string, to?: string) =>
    api.get('/api/v1/reports/events/summary', { params: { from, to } }),
  userActivity: (from?: string, to?: string, agentId?: string) =>
    api.get('/api/v1/reports/users/activity', { params: { from, to, agent_id: agentId } }),
  byRule: (from?: string, to?: string, agentId?: string) =>
    api.get<{ period: { from: string; to: string }; rows: RuleReportRow[] }>(
      '/api/v1/reports/by-rule', { params: { from, to, ...(agentId ? { agent_id: agentId } : {}) } }),
  byGroup: (from?: string, to?: string) =>
    api.get<{ period: { from: string; to: string }; rows: GroupReportRow[] }>(
      '/api/v1/reports/by-group', { params: { from, to } }),
  sensitiveTypes: (from?: string, to?: string, groupId?: number) =>
    api.get<SensitiveTypesReport>('/api/v1/reports/sensitive-types', {
      params: { from, to, ...(groupId ? { group_id: groupId } : {}) },
    }),
  agentDetail: (agentId: string, from?: string, to?: string) =>
    api.get<AgentReportData>('/api/v1/reports/agent-detail', { params: { agent_id: agentId, from, to } }),
  ruleDetail: (rule: string, from?: string, to?: string) =>
    api.get<RuleReportData>('/api/v1/reports/rule-detail', { params: { rule, from, to } }),
}

export interface AgentReportData {
  period: { from: string; to: string }
  agent: Agent
  total_events: number
  critical_events: number
  events_by_type: Array<{ type: string; count: number }>
  events_by_rule: RuleReportRow[]
  trend: Array<{ day: string; count: number }>
}

export interface RuleReportData {
  period: { from: string; to: string }
  rule: string
  total_events: number
  events_by_agent: Array<{ agent_id: string; hostname: string; count: number }>
  by_severity: Array<{ severity: string; count: number }>
  trend: Array<{ day: string; count: number }>
}

export interface SensitiveTypesReport {
  period: { from: string; to: string }
  total: number
  types: Array<{ key: string; label: string; color: string; count: number }>
  actions: Array<{ action: string; count: number }>
}

export interface GroupReportRow {
  group_id: number
  group_name: string
  agent_count: number
  total_events: number
  critical_events: number
}

export const searchAPI = {
  query: (q: string, from = 0, size = 20) =>
    api.get<SearchResult>('/api/v1/search', { params: { q, from, size } }),
}

export const versionAPI = {
  get: () => api.get<{ version: string; build_commit: string; build_date: string }>('/api/v1/version'),
}

export interface LicenseStatus {
  status: 'licensed' | 'expired' | 'demo'
  customer: string
  license_id: string
  expires_at: string | null
  max_agents: number
  used_agents: number
  detail: string
}

export const licenseAPI = {
  get: () => api.get<LicenseStatus>('/api/v1/license'),
  upload: (content: string) =>
    api.post<LicenseStatus>('/api/v1/license', content, {
      headers: { 'Content-Type': 'application/json' },
      transformRequest: [(d) => d],
    }),
}

export interface AgentPackageInfo {
  version: string
  size_bytes: number
  modified_at: string
}

export const agentPackageAPI = {
  download: () =>
    api.get('/api/v1/agent/download', { responseType: 'blob' }),
  regenerateToken: () =>
    api.post('/api/v1/agent/token/regenerate'),
  info: () =>
    api.get<AgentPackageInfo>('/api/v1/agent/package/info'),
}
