import axios, {
  AxiosError,
  AxiosInstance,
  AxiosRequestConfig,
  AxiosResponse,
  InternalAxiosRequestConfig,
} from 'axios'
import type {
  Asset,
  Finding,
  ScanPolicy,
  AlertIntegration,
  Invitation,
  APIKey,
  DigestConfig,
  PaginatedResponse,
  ScansListResponse,
  ScanStatusResponse,
  AuditLogEntry,
  DashboardData,
  AssetDetailData,
  ChangeEvent,
  VerifiedDomain,
  VerificationChallenge,
  WsTicket,
  EnrichmentProvider,
  EnrichmentProviderUpsert,
  SlaPolicy,
  SlaPolicyDetail,
  SlaPolicyVersion,
  SlaPolicyVersionDetail,
  SlaRuleInput,
  SlaRecalculationRun,
  FindingTimelineEvent,
} from './types'
import type { AssetGraphData } from '../AssetGraph'

export const API_PREFIX = import.meta.env.VITE_API_BASE || '/api/v1'

/** Pull a human-readable message out of the v1 error envelope. */
export function getApiErrorMessage(error: unknown, fallback = 'Something went wrong'): string {
  if (axios.isAxiosError(error)) {
    const envelope = error.response?.data as { error?: { message?: string } } | undefined
    if (envelope?.error?.message) return envelope.error.message
    if (typeof error.response?.data === 'string' && error.response.data) return error.response.data
    if (error.message) return error.message
  }
  return fallback
}

/** Pull the machine-readable v1 error code out of the error envelope. */
export function getApiErrorCode(error: unknown): string | undefined {
  if (axios.isAxiosError(error)) {
    const envelope = error.response?.data as { error?: { code?: string } } | undefined
    return envelope?.error?.code
  }
  return undefined
}

export type StepUpHandler = () => Promise<void>

let stepUpRequiredHandler: StepUpHandler | null = null

/**
 * Upper bound on step-up re-verification attempts per original request.
 * Each retry requires a successful verification (a dialog the user fills
 * in), so the bound only exists to stop pathological loops; the realistic
 * path is 1 attempt, plus 1 more when the access token rotates between
 * verification and the retried call (marker is bound to the token's jti).
 */
const STEPUP_MAX_RETRIES = 3

/**
 * Register the global handler invoked when any request is answered with a
 * `403 step_up_required` envelope. The handler should open a step-up
 * dialog and resolve once the backend marker is granted (or reject to
 * abort). Registered by StepUpDialog; cleared on unmount.
 */
export function setStepUpRequiredHandler(handler: StepUpHandler | null): void {
  stepUpRequiredHandler = handler
}

/** Test/inspection accessor for the registered step-up handler. */
export function getStepUpRequiredHandler(): StepUpHandler | null {
  return stepUpRequiredHandler
}

export interface AuthUser {
  id: number
  username: string
  email: string
  role: string
  organization_id: number
  organization_name: string | null
  permissions: string[]
  totp_enabled?: boolean
}

export interface TokenBundle {
  access_token: string
  refresh_token: string
  user?: AuthUser
}

export interface MfaChallenge {
  mfa_required: true
  challenge: string
}

export interface EnrollRequired {
  scope: 'enroll_2fa'
  token: string
}

export type LoginResult = TokenBundle | MfaChallenge | EnrollRequired

export interface TotpEnroll {
  secret: string
  otpauth_uri: string
}

export interface RecoveryCodeList {
  recovery_codes: string[]
}

class ApiClient {
  private client: AxiosInstance
  private accessToken: string | null = null
  private refreshToken: string | null = null
  private isRefreshing = false
  private failedQueue: Array<{
    resolve: (value: unknown) => void
    reject: (reason: unknown) => void
  }> = []

  constructor() {
    this.client = axios.create({
      baseURL: API_PREFIX,
      headers: {
        'Content-Type': 'application/json',
      },
      withCredentials: true,
    })

    this.client.interceptors.request.use(
      (config: InternalAxiosRequestConfig) => {
        if (this.accessToken) {
          config.headers.Authorization = `Bearer ${this.accessToken}`
        }
        const apiKey = localStorage.getItem('api_key')
        if (apiKey && !config.headers.Authorization) {
          config.headers['X-API-Key'] = apiKey
        }
        return config
      },
      (error) => Promise.reject(error),
    )

    this.client.interceptors.response.use(
      (response) => {
        // Most callers receive the unwrapped body. SLA draft reads/writes
        // opt into the full response (``__raw``) so the ETag header survives.
        if ((response.config as InternalAxiosRequestConfig & { __raw?: boolean }).__raw) {
          return response
        }
        return response.data
      },
      async (error: AxiosError) => {
        const originalRequest = error.config as InternalAxiosRequestConfig & {
          _retry?: boolean
          _stepupRetries?: number
        }

        if (error.response?.status === 401 && !originalRequest._retry) {
          if (this.isRefreshing) {
            return new Promise((resolve, reject) => {
              this.failedQueue.push({ resolve, reject })
            })
              .then((token) => {
                originalRequest.headers.Authorization = `Bearer ${token}`
                return this.client(originalRequest)
              })
              .catch((err) => Promise.reject(err))
          }

          originalRequest._retry = true
          this.isRefreshing = true

          try {
            const response = await axios.post(`${API_PREFIX}/auth/refresh`, {
              refresh_token: this.refreshToken,
            })
            const { access_token, refresh_token } = response.data
            this.setTokens(access_token, refresh_token)
            this.processQueue(null, access_token)
            originalRequest.headers.Authorization = `Bearer ${access_token}`
            return this.client(originalRequest)
          } catch (err) {
            this.processQueue(err instanceof Error ? err : new Error(String(err)), null)
            this.clearTokens()
            window.location.href = '/login'
            return Promise.reject(err)
          } finally {
            this.isRefreshing = false
          }
        }

        if (
          error.response?.status === 403 &&
          getApiErrorCode(error) === 'step_up_required' &&
          originalRequest.url !== '/auth/step-up'
        ) {
          const handler = stepUpRequiredHandler
          if (!handler) {
            return Promise.reject(error)
          }
          const tried = originalRequest._stepupRetries ?? 0
          if (tried >= STEPUP_MAX_RETRIES) {
            return Promise.reject(error)
          }
          // Retry the original request after the dialog reports a
          // successful step-up. The marker is granted for the access jti
          // PRESENTED at grant time; the request interceptor re-attaches
          // the CURRENT access token on every attempt. If the token was
          // refreshed between verification and the retried call (new
          // jti, marker bound to the old one), the backend answers
          // 403 step_up_required again and the dialog REOPENS for a
          // fresh verification (bounded, see STEPUP_MAX_RETRIES) rather
          // than surfacing an opaque error. This "dialog reappears"
          // behavior was chosen over silently re-binding the marker on
          // token refresh, which would require user credentials on
          // rotation; each step is still audited server-side.
          originalRequest._stepupRetries = tried + 1
          return handler().then(() => this.client(originalRequest))
        }

        return Promise.reject(error)
      },
    )
  }

  /**
   * One-shot token refresh usable outside the axios interceptor (e.g. the
   * SSE scan-event stream, which cannot use an interceptor): exchanges the
   * current refresh token for a fresh pair. Throws when there is no refresh
   * token or the endpoint rejects (rotation).
   */
  async refreshTokens(): Promise<void> {
    const refresh = this.refreshToken ?? localStorage.getItem('refresh_token')
    if (!refresh) {
      throw new Error('no refresh token available')
    }
    const response = await axios.post(`${API_PREFIX}/auth/refresh`, {
      refresh_token: refresh,
    })
    const { access_token, refresh_token } = response.data
    this.setTokens(access_token, refresh_token)
  }

  /** Current access token for non-axios transports (e.g. the SSE stream). */
  getAccessToken(): string | null {
    return this.accessToken ?? localStorage.getItem('access_token')
  }

  setTokens(access: string, refresh: string) {
    this.accessToken = access
    this.refreshToken = refresh
    localStorage.setItem('access_token', access)
    localStorage.setItem('refresh_token', refresh)
  }

  /** Store a restricted (e.g. enroll_2fa) token for setup flows. */
  useRestrictedToken(token: string) {
    this.accessToken = token
    this.refreshToken = null
    localStorage.setItem('access_token', token)
    localStorage.removeItem('refresh_token')
  }

  clearTokens() {
    this.accessToken = null
    this.refreshToken = null
    localStorage.removeItem('access_token')
    localStorage.removeItem('refresh_token')
    localStorage.removeItem('api_key')
  }

  loadTokens() {
    this.accessToken = localStorage.getItem('access_token')
    this.refreshToken = localStorage.getItem('refresh_token')
  }

  setApiKey(key: string) {
    localStorage.setItem('api_key', key)
  }

  get isAuthenticated(): boolean {
    return !!this.accessToken
  }

  private processQueue(error: Error | null, token: string | null) {
    this.failedQueue.forEach(({ resolve, reject }) => {
      if (error) reject(error)
      else resolve(token)
    })
    this.failedQueue = []
  }

  private get<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
    return this.client.get<T, T>(url, config) as Promise<T>
  }

  private post<T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> {
    return this.client.post<T, T>(url, data, config) as Promise<T>
  }

  private patch<T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> {
    return this.client.patch<T, T>(url, data, config) as Promise<T>
  }

  private put<T>(url: string, data?: unknown, config?: AxiosRequestConfig): Promise<T> {
    return this.client.put<T, T>(url, data, config) as Promise<T>
  }

  private delete<T>(url: string, config?: AxiosRequestConfig): Promise<T> {
    return this.client.delete<T, T>(url, config) as Promise<T>
  }

  /**
   * Perform a request and return both the body and the ``ETag`` header.
   *
   * Draft SLA reads/mutations use optimistic locking: the state token lives
   * only in component memory (never localStorage) and is echoed back as
   * ``If-Match``. A missing ETag is reported as ``null``.
   */
  private async requestWithEtag<T>(
    config: AxiosRequestConfig,
  ): Promise<{ data: T; etag: string | null }> {
    const response = await this.client.request<T, AxiosResponse<T>>({
      ...config,
      __raw: true,
    } as AxiosRequestConfig)
    const raw = response.headers?.etag ?? response.headers?.ETag ?? null
    return { data: response.data, etag: typeof raw === 'string' ? raw : null }
  }

  // ── auth ───────────────────────────────────────────────────────────────────
  async login(username: string, password: string): Promise<LoginResult> {
    return this.post<LoginResult>('/auth/login', { username, password }).then((data) => {
      if ('access_token' in data && 'refresh_token' in data) {
        this.setTokens((data as TokenBundle).access_token, (data as TokenBundle).refresh_token)
      }
      return data
    })
  }

  async login2fa(challenge: string, code: string): Promise<TokenBundle> {
    return this.post<TokenBundle>('/auth/login/2fa', { challenge, code }).then((data) => {
      this.setTokens(data.access_token, data.refresh_token)
      return data
    })
  }

  async enroll2fa(password: string, code?: string): Promise<TotpEnroll> {
    return this.post<TotpEnroll>('/auth/2fa/enroll', { password, code })
  }

  async confirm2fa(code: string): Promise<RecoveryCodeList> {
    return this.post<RecoveryCodeList>('/auth/2fa/confirm', { code })
  }

  async disable2fa(password: string, code: string) {
    return this.post('/auth/2fa/disable', { password, code })
  }

  async regenerate2faCodes(password: string, code: string): Promise<RecoveryCodeList> {
    return this.post<RecoveryCodeList>('/auth/2fa/regenerate-codes', { password, code })
  }

  async setRequire2fa(enabled: boolean): Promise<{ require_2fa: boolean }> {
    return this.post('/organizations/2fa-requirement', { enabled })
  }

  /**
   * Refresh tokens once from anywhere (step-up dialog precheck, SSE stream
   * re-auth). See `refreshTokens()` for the implementation.
   * Kept as a tiny alias for clarity at call sites that hand `refresh`
   * into `subscribeScanEvents`.
   */
  refreshTokenOnce(): Promise<void> {
    return this.refreshTokens()
  }

  async adminReset2fa(username: string) {
    return this.post('/auth/admin/reset-2fa', { username })
  }

  /** Step-up re-authentication (see StepUpDialog / step-up tests v1.6.x). */
  async stepUp(password: string, code?: string) {
    return this.post('/auth/step-up', { password, ...(code ? { code } : {}) })
  }

  async register(data: {
    username: string
    email: string
    password: string
    organization: string
  }): Promise<TokenBundle> {
    return this.post<TokenBundle>('/auth/register', data).then((bundle) => {
      this.setTokens(bundle.access_token, bundle.refresh_token)
      return bundle
    })
  }

  async logout() {
    await this.post('/auth/logout', {
      refresh_token: this.refreshToken,
    })
    this.clearTokens()
  }

  async getMe(): Promise<AuthUser> {
    return this.get<AuthUser>('/auth/me')
  }

  // ── dashboard / assets ─────────────────────────────────────────────────────
  async getDashboard(): Promise<DashboardData> {
    return this.get<DashboardData>('/dashboard')
  }

  async getAssets(params?: {
    page?: number
    page_size?: number
    search?: string
    criticality?: string
  }): Promise<PaginatedResponse<Asset>> {
    return this.get<PaginatedResponse<Asset>>('/assets', { params })
  }

  async getAsset(assetId: number) {
    return this.get<AssetDetailData>(`/assets/${assetId}`)
  }

  async getAssetGraph(assetId: number) {
    return this.get<AssetGraphData>(`/assets/${assetId}/graph`)
  }

  // ── findings ───────────────────────────────────────────────────────────────
  async getFindings(params?: {
    page?: number
    page_size?: number
    severity?: string
    category?: string
    asset_id?: number
    /**
     * One or more workflow statuses. Arrays are comma-joined because the
     * backend accepts repeated *and* comma-separated ``status`` values;
     * comma-joining avoids axios's default ``status[]=`` array encoding.
     */
    status?: string | string[]
  }): Promise<PaginatedResponse<Finding>> {
    const { status, ...rest } = params ?? {}
    const normalized = Array.isArray(status) ? status.join(',') : status
    return this.get<PaginatedResponse<Finding>>('/findings', {
      params: { ...rest, ...(normalized ? { status: normalized } : {}) },
    })
  }

  async getFinding(findingId: number): Promise<Finding> {
    return this.get<Finding>(`/findings/${findingId}`)
  }

  async getFindingTimeline(
    findingId: number,
    params?: { page?: number; page_size?: number },
  ): Promise<PaginatedResponse<FindingTimelineEvent>> {
    return this.get<PaginatedResponse<FindingTimelineEvent>>(`/findings/${findingId}/timeline`, {
      params,
    })
  }

  // ── SLA policies (Phase 4b.5) ─────────────────────────────────────────────
  async listSlaPolicies(includeArchived = false): Promise<SlaPolicy[]> {
    return this.get<SlaPolicy[]>('/organizations/sla-policies', {
      params: includeArchived ? { include_archived: true } : undefined,
    })
  }

  async getSlaPolicy(policyId: number): Promise<SlaPolicyDetail> {
    return this.get<SlaPolicyDetail>(`/organizations/sla-policies/${policyId}`)
  }

  async createSlaPolicy(data: { name: string; description?: string | null }): Promise<{
    policy: SlaPolicy
    draft: SlaPolicyVersion
  }> {
    return this.post('/organizations/sla-policies', data)
  }

  async updateSlaPolicy(
    policyId: number,
    data: { name?: string; description?: string | null },
  ): Promise<SlaPolicy> {
    return this.patch<SlaPolicy>(`/organizations/sla-policies/${policyId}`, data)
  }

  async archiveSlaPolicy(policyId: number): Promise<SlaPolicy> {
    return this.post<SlaPolicy>(`/organizations/sla-policies/${policyId}/archive`)
  }

  async listSlaPolicyVersions(policyId: number): Promise<SlaPolicyVersion[]> {
    return this.get<SlaPolicyVersion[]>(`/organizations/sla-policies/${policyId}/versions`)
  }

  async getSlaPolicyVersion(
    policyId: number,
    versionId: number,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'get',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}`,
    })
  }

  async createSlaPolicyVersion(
    policyId: number,
    data: { from_version_id?: number | null; notes?: string | null },
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'post',
      url: `/organizations/sla-policies/${policyId}/versions`,
      data,
    })
  }

  async updateSlaPolicyVersion(
    policyId: number,
    versionId: number,
    data: { notes?: string | null },
    etag: string | null,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'patch',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}`,
      data,
      headers: etag ? { 'If-Match': etag } : undefined,
    })
  }

  async putSlaRules(
    policyId: number,
    versionId: number,
    rules: SlaRuleInput[],
    etag: string | null,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'put',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}/rules`,
      data: { rules },
      headers: etag ? { 'If-Match': etag } : undefined,
    })
  }

  async deleteSlaRule(
    policyId: number,
    versionId: number,
    ruleId: number,
    etag: string | null,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'delete',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}/rules/${ruleId}`,
      headers: etag ? { 'If-Match': etag } : undefined,
    })
  }

  async reorderSlaRules(
    policyId: number,
    versionId: number,
    orderedRuleIds: number[],
    etag: string | null,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'put',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}/rules:reorder`,
      data: { ordered_rule_ids: orderedRuleIds },
      headers: etag ? { 'If-Match': etag } : undefined,
    })
  }

  async publishSlaVersion(
    policyId: number,
    versionId: number,
    etag: string | null,
  ): Promise<{ data: SlaPolicyVersionDetail; etag: string | null }> {
    return this.requestWithEtag<SlaPolicyVersionDetail>({
      method: 'post',
      url: `/organizations/sla-policies/${policyId}/versions/${versionId}/publish`,
      headers: etag ? { 'If-Match': etag } : undefined,
    })
  }

  async activateSlaPolicy(policyId: number, versionId: number): Promise<SlaPolicy> {
    return this.post<SlaPolicy>(`/organizations/sla-policies/${policyId}/activate`, {
      version_id: versionId,
    })
  }

  async deactivateSlaPolicy(policyId: number): Promise<SlaPolicy> {
    return this.post<SlaPolicy>(`/organizations/sla-policies/${policyId}/deactivate`)
  }

  async setDefaultSlaPolicy(policyId: number): Promise<{
    organization_id: number
    default_sla_policy_id: number
  }> {
    return this.put('/organizations/sla-default-policy', { policy_id: policyId })
  }

  async assignAssetSlaPolicy(
    assetId: number,
    policyId: number,
  ): Promise<{ asset_id: number; policy_id: number }> {
    return this.put(`/assets/${assetId}/sla-policy`, { policy_id: policyId })
  }

  async unassignAssetSlaPolicy(assetId: number): Promise<void> {
    return this.delete<void>(`/assets/${assetId}/sla-policy`)
  }

  async startSlaRecalculation(payload: {
    mode: 'backfill' | 'recalculate'
    dry_run: boolean
    asset_id?: number
    policy_id?: number
  }): Promise<SlaRecalculationRun> {
    return this.post<SlaRecalculationRun>('/organizations/sla-recalculations', payload)
  }

  async getSlaRecalculation(runId: string): Promise<SlaRecalculationRun> {
    return this.get<SlaRecalculationRun>(`/organizations/sla-recalculations/${runId}`)
  }

  // ── change events (asset history) ────────────────────────────────────────
  async getRecentChanges(params?: {
    page?: number
    page_size?: number
    severity?: string
    asset_id?: number
  }): Promise<PaginatedResponse<ChangeEvent>> {
    return this.get<PaginatedResponse<ChangeEvent>>('/alerts', { params })
  }

  // ── scans ──────────────────────────────────────────────────────────────────
  async startScan(domain: string) {
    return this.post('/scans', { domain })
  }

  async getScan(scanId: number): Promise<ScanStatusResponse> {
    return this.get<ScanStatusResponse>(`/scans/${scanId}`)
  }

  /** Obtain a single-use, short-lived ticket to authenticate a WebSocket
   *  connection to ``GET /scans/{id}/ws`` (browsers cannot set custom
   *  WebSocket headers). */
  async getWsTicket(scanId: number): Promise<WsTicket> {
    return this.post<WsTicket>(`/scans/${scanId}/ws-ticket`)
  }

  async getScans(params?: {
    page?: number
    page_size?: number
    status?: string
  }): Promise<ScansListResponse> {
    return this.get<ScansListResponse>('/scans', { params })
  }

  async getAuditLogs(params?: {
    page?: number
    page_size?: number
    action?: string
    actor?: string
    since?: string
    until?: string
    ip?: string
  }): Promise<PaginatedResponse<AuditLogEntry>> {
    return this.get<PaginatedResponse<AuditLogEntry>>('/audit-logs', { params })
  }

  async changePassword(payload: {
    current_password: string
    new_password: string
    code?: string
  }): Promise<{ message: string }> {
    return this.post<{ message: string }>('/auth/change-password', payload)
  }

  async requestVerification(
    domain: string,
    method: 'dns_txt' | 'http_file',
  ): Promise<VerificationChallenge> {
    return this.post<VerificationChallenge>('/scans/verify-ownership', { domain, method })
  }

  async checkVerification(domain: string): Promise<{ verified: boolean; message: string }> {
    return this.get('/scans/verify-ownership/check', { params: { domain } })
  }

  async listVerifiedDomains(): Promise<{ items: VerifiedDomain[] }> {
    return this.get('/scans/verified-domains')
  }

  // ── scan policies ──────────────────────────────────────────────────────────
  async getScanPolicies(): Promise<ScanPolicy[]> {
    return this.get<ScanPolicy[]>('/scan-policies')
  }

  async createScanPolicy(data: {
    name: string
    asset_id: number
    frequency: string
    scope: string
    cron_expression?: string | null
  }): Promise<ScanPolicy> {
    return this.post<ScanPolicy>('/scan-policies', data)
  }

  async updateScanPolicy(
    policyId: number,
    data: Partial<{
      name: string
      frequency: string
      scope: string
      cron_expression: string
      is_active: boolean
    }>,
  ) {
    return this.patch(`/scan-policies/${policyId}`, data)
  }

  async deleteScanPolicy(policyId: number) {
    return this.delete(`/scan-policies/${policyId}`)
  }

  async runScanPolicy(policyId: number) {
    return this.post(`/scan-policies/${policyId}/run-now`)
  }

  // ── organizations ──────────────────────────────────────────────────────────
  async getOrganization(): Promise<{ id: number; name: string; require_2fa?: boolean }> {
    return this.get('/organizations/me')
  }

  async listInvitations(): Promise<Invitation[]> {
    return this.get<Invitation[]>('/organizations/invitations')
  }

  async createInvitation(email: string, role: string) {
    return this.post('/organizations/invitations', { email, role })
  }

  async revokeInvitation(id: number) {
    return this.post(`/organizations/invitations/${id}/revoke`)
  }

  async listApiKeys(): Promise<APIKey[]> {
    return this.get<APIKey[]>('/organizations/api-keys')
  }

  async createApiKey(data: {
    name: string
    scopes: string
    expires_days?: number
  }): Promise<APIKey & { key: string }> {
    return this.post('/organizations/api-keys', data)
  }

  async deleteApiKey(id: number) {
    return this.delete(`/organizations/api-keys/${id}`)
  }

  // ── alerting ───────────────────────────────────────────────────────────────
  async createAlertIntegration(data: {
    name: string
    channel: string
    webhook_url?: string
    min_severity: string
    secret?: string
    jira_base_url?: string
    jira_project_key?: string
    jira_email?: string
    jira_api_token?: string
    jira_issue_type?: string
  }) {
    return this.post('/alerting/integrations', data)
  }

  async listAlertIntegrations(): Promise<AlertIntegration[]> {
    return this.get<AlertIntegration[]>('/alerting/integrations')
  }

  async updateAlertIntegration(
    id: number,
    data: {
      webhook_url?: string
      secret?: string
      jira_api_token?: string
      min_severity?: string
      is_active?: boolean
    },
  ) {
    return this.patch(`/alerting/integrations/${id}`, data)
  }

  async deleteAlertIntegration(id: number) {
    return this.delete(`/alerting/integrations/${id}`)
  }

  async testAlertIntegration(id: number) {
    return this.post(`/alerting/integrations/${id}/test`)
  }

  async getDigestConfig(): Promise<DigestConfig> {
    return this.get<DigestConfig>('/alerting/digest')
  }

  async createDigestConfig(data: {
    frequency: string
    day_of_week: number
    hour_utc: number
    recipient_emails: string
    min_severity: string
  }) {
    return this.post('/alerting/digest', data)
  }

  async updateDigestConfig(
    data: Partial<{
      frequency: string
      day_of_week: number
      hour_utc: number
      recipient_emails: string
      min_severity: string
      is_active: boolean
    }>,
  ) {
    return this.patch('/alerting/digest', data)
  }

  async deleteDigestConfig() {
    return this.delete('/alerting/digest')
  }

  // ── reports ────────────────────────────────────────────────────────────────
  async exportFindingsCsv(params?: {
    asset_id?: number
    since?: string
    severity?: string
    /** Optional workflow-status filter (all statuses by default). */
    status?: string[]
  }) {
    return this.post<Blob>('/reports/export/findings/csv', params ?? {}, {
      responseType: 'blob',
    })
  }

  async exportAssetsCsv() {
    return this.post<Blob>(
      '/reports/export/assets/csv',
      {},
      {
        responseType: 'blob',
      },
    )
  }

  async exportScansCsv(params?: { since?: string }) {
    return this.post<Blob>('/reports/export/scans/csv', params ?? {}, {
      responseType: 'blob',
    })
  }

  async exportDomainsCsv() {
    return this.post<Blob>(
      '/reports/export/domains/csv',
      {},
      {
        responseType: 'blob',
      },
    )
  }

  async exportAllCsv() {
    return this.post<Blob>(
      '/reports/export/all/csv',
      {},
      {
        responseType: 'blob',
      },
    )
  }

  async getExecutiveSummaryPdf(assetId?: number, since?: string) {
    const params: Record<string, string | number> = {}
    if (assetId) params.asset_id = assetId
    if (since) params.since = since
    return this.get<Blob>('/reports/pdf/executive-summary', {
      params,
      responseType: 'blob',
    })
  }

  async getFindingPdf(findingId: number) {
    return this.get<Blob>(`/reports/pdf/finding/${findingId}`, {
      responseType: 'blob',
    })
  }

  // ── enrichment providers ────────────────────────────────────────────────
  async listEnrichmentProviders(): Promise<EnrichmentProvider[]> {
    return this.get<EnrichmentProvider[]>('/enrichment/providers')
  }

  async upsertEnrichmentProvider(
    name: string,
    data: EnrichmentProviderUpsert,
  ): Promise<EnrichmentProvider> {
    return this.put<EnrichmentProvider>(`/enrichment/providers/${name}`, data)
  }

  async deleteEnrichmentProvider(name: string) {
    return this.delete(`/enrichment/providers/${name}`)
  }
}

export const api = new ApiClient()
