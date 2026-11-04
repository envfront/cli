package api

import (
	"github.com/feenv/frontend-env/backend/pkg/bundle"
	"github.com/feenv/frontend-env/backend/pkg/keys"
)

type DeviceStart struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
}

type DevicePoll struct {
	Token string `json:"token"`
	User  User   `json:"user"`
}

type User struct {
	ID          string      `json:"id"`
	Email       string      `json:"email"`
	Name        string      `json:"name"`
	HasUserKey  bool        `json:"has_user_key"`
	HasPassword bool        `json:"has_password"`
	OAuth       []OAuthLink `json:"oauth,omitempty"`
	CreatedAt   string      `json:"created_at"`
}

type OAuthLink struct {
	Provider string `json:"provider"`
}

type Org struct {
	ID        string `json:"id"`
	Slug      string `json:"slug"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Plan      string `json:"plan"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
}

type Me struct {
	User User  `json:"user"`
	Orgs []Org `json:"orgs"`
}

type Team struct {
	ID    string `json:"id"`
	OrgID string `json:"org_id"`
	Slug  string `json:"slug"`
	Name  string `json:"name"`
	Role  string `json:"role"`
}

type Member struct {
	UserID     string            `json:"user_id"`
	Email      string            `json:"email"`
	Name       string            `json:"name"`
	Role       string            `json:"role"`
	TeamRoles  map[string]string `json:"team_roles"`
	HasUserKey bool              `json:"has_user_key"`
}

type SigningKey struct {
	Kid       string `json:"kid"`
	Pub       string `json:"pub"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
	CreatedBy string `json:"created_by"`
	Grants    int    `json:"grants,omitempty"`
}

type ProjectSettings struct {
	Origins            []string `json:"origins"`
	SSEEnabled         bool     `json:"sse_enabled"`
	DefaultExpiresDays int      `json:"default_expires_days"`
}

type Project struct {
	ID          string          `json:"id"`
	OrgID       string          `json:"org_id"`
	TeamID      string          `json:"team_id"`
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	SigningKeys []SigningKey    `json:"signing_keys"`
	ActiveKid   string          `json:"active_kid"`
	PublishVia  string          `json:"publish_via"`
	Settings    ProjectSettings `json:"settings"`
	CreatedAt   string          `json:"created_at"`
}

// ActivePublicKeys returns "ed25519:..." strings for keys with status active.
func (p *Project) ActivePublicKeys() []string {
	var out []string
	for _, k := range p.SigningKeys {
		if k.Status == "active" {
			out = append(out, k.Pub)
		}
	}
	return out
}

// Key finds a signing key by kid.
func (p *Project) Key(kid string) *SigningKey {
	for i := range p.SigningKeys {
		if p.SigningKeys[i].Kid == kid {
			return &p.SigningKeys[i]
		}
	}
	return nil
}

type AddKeyRequest struct {
	Kid       string     `json:"kid"`
	Pub       string     `json:"pub"`
	SelfGrant keys.Grant `json:"self_grant"`
}

type Grant struct {
	ID        string `json:"id"`
	ProjectID string `json:"project_id"`
	Kid       string `json:"kid"`
	UserID    string `json:"user_id"`
	Email     string `json:"email"`
	GrantedBy string `json:"granted_by"`
	CreatedAt string `json:"created_at"`
}

type MyGrant struct {
	Kid     string     `json:"kid"`
	Wrapped keys.Grant `json:"wrapped"`
}

type CreateGrantRequest struct {
	Kid     string     `json:"kid"`
	UserID  string     `json:"user_id"`
	Wrapped keys.Grant `json:"wrapped"`
}

type Env struct {
	ID            string `json:"id"`
	ProjectID     string `json:"project_id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	LatestVersion int64  `json:"latest_version"`
	LatestHash    string `json:"latest_hash"`
	LatestExpires *int64 `json:"latest_expires_at,omitempty"`
	Protected     bool   `json:"protected"`
	CreatedAt     string `json:"created_at"`
}

type Draft struct {
	Values      map[string]string `json:"values"`
	BaseVersion int64             `json:"base_version"`
	UpdatedBy   string            `json:"updated_by"`
	UpdatedAt   string            `json:"updated_at"`
}

type Release struct {
	ID          string           `json:"id"`
	Version     int64            `json:"version"`
	Hash        string           `json:"hash"`
	Prev        *string          `json:"prev"`
	Kid         string           `json:"kid"`
	Size        int              `json:"size"`
	IssuedAt    int64            `json:"issued_at,omitempty"`
	ExpiresAt   *int64           `json:"expires_at"`
	PublishedBy string           `json:"published_by"`
	CreatedAt   string           `json:"created_at"`
	Envelope    *bundle.Envelope `json:"envelope,omitempty"`
}

type ReleasePage struct {
	Items      []Release `json:"items"`
	NextCursor *string   `json:"next_cursor"`
}

// UserKeyBlob mirrors keys.UserKeyBlob on the wire.
type UserKeyBlob = keys.UserKeyBlob

// ---- M2: webhooks, tokens ----

type Webhook struct {
	ID              string   `json:"id"`
	ProjectID       string   `json:"project_id"`
	URL             string   `json:"url"`
	Events          []string `json:"events"`
	Active          bool     `json:"active"`
	Kind            string   `json:"kind"`
	SecretSet       bool     `json:"secret_set"`
	CreatedAt       string   `json:"created_at"`
	LastStatus      *int     `json:"last_status"`
	LastDeliveredAt string   `json:"last_delivered_at,omitempty"`
}

// WebhookCreated is the POST response: the webhook plus the secret, shown once.
type WebhookCreated struct {
	Webhook
	Secret string `json:"secret,omitempty"`
}

type Delivery struct {
	ID          string `json:"id"`
	WebhookID   string `json:"webhook_id"`
	Event       string `json:"event"`
	Status      int    `json:"status"`
	Attempt     int    `json:"attempt"`
	DurationMS  int    `json:"duration_ms"`
	Error       string `json:"error"`
	CreatedAt   string `json:"created_at"`
	NextRetryAt string `json:"next_retry_at,omitempty"`
}

type Token struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	ProjectIDs []string `json:"project_ids"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
	ExpiresAt  string   `json:"expires_at,omitempty"`
	CreatedAt  string   `json:"created_at"`
}

// ---- M3: org limits, billing, usage, project create ----

// OrgLimits are the plan limits reported by GET /v1/orgs/{org}. A value
// <= 0 means unlimited.
type OrgLimits struct {
	Members              int `json:"members"`
	Teams                int `json:"teams"`
	Projects             int `json:"projects"`
	EnvsPerProject       int `json:"envs_per_project"`
	PayloadBytes         int `json:"payload_bytes"`
	SSE                  int `json:"sse"`
	Webhooks             int `json:"webhooks"`
	PollMinS             int `json:"poll_min_s"`
	ReleaseRetentionDays int `json:"release_retention_days"`
	AuditRetentionDays   int `json:"audit_retention_days"`
}

// OrgBilling is the billing summary embedded in Org.
type OrgBilling struct {
	Status            string `json:"status"`
	CurrentPeriodEnd  string `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd bool   `json:"cancel_at_period_end"`
	GraceUntil        string `json:"grace_until,omitempty"`
}

// OrgDetail is GET /v1/orgs/{org}: Org plus limits and billing.
type OrgDetail struct {
	Org
	Limits  *OrgLimits  `json:"limits,omitempty"`
	Billing *OrgBilling `json:"billing,omitempty"`
}

// Billing is GET /v1/orgs/{org}/billing. Enabled is false when the server
// has no billing provider configured.
type Billing struct {
	Enabled           *bool        `json:"enabled,omitempty"`
	Plan              string       `json:"plan"`
	Status            string       `json:"status"`
	CurrentPeriodEnd  string       `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd bool         `json:"cancel_at_period_end"`
	GraceUntil        string       `json:"grace_until,omitempty"`
	Seats             int          `json:"seats"`
	Limits            *OrgLimits   `json:"limits,omitempty"`
	UsageMonth        *UsageTotals `json:"usage_month,omitempty"`
}

type UsageItem struct {
	Day       string `json:"day"`
	ProjectID string `json:"project_id"`
	Requests  int64  `json:"requests"`
	SSEPeak   int64  `json:"sse_peak"`
	Bytes     int64  `json:"bytes"`
}

type UsageTotals struct {
	Requests int64 `json:"requests"`
	SSEPeak  int64 `json:"sse_peak"`
	Bytes    int64 `json:"bytes"`
}

type UsagePage struct {
	Items  []UsageItem `json:"items"`
	Totals UsageTotals `json:"totals"`
}

type SigningKeyRef struct {
	Kid string `json:"kid"`
	Pub string `json:"pub"`
}

// CreateProjectRequest registers only the public half of a signing key the
// client generated, plus that key wrapped for the creator's user key.
type CreateProjectRequest struct {
	Name       string        `json:"name"`
	Slug       string        `json:"slug"`
	SigningKey SigningKeyRef `json:"signing_key"`
	SelfGrant  keys.Grant    `json:"self_grant"`
}
