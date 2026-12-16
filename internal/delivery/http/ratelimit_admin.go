package http

import (
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/identityhub/identityhub/internal/domain"
	usecaseaudit "github.com/identityhub/identityhub/internal/usecase/audit"
)

// userLimitKeys lists every per-user limiter key for u. Login and forgot
// keys are built from what the visitor typed, so both username and email
// forms are covered. Per-IP buckets are deliberately excluded: they are
// shared with other people.
func userLimitKeys(u domain.User) []string {
	id := u.ID.String()
	keys := []string{
		"totp:user:" + id, "totp:lock:" + id, "change:user:" + id,
		"upload:user:" + id, "apikey:user:" + id,
	}
	for _, login := range []string{u.Username, u.Email} {
		login = strings.ToLower(strings.TrimSpace(login))
		if login == "" {
			continue
		}
		keys = append(keys, "login:user:"+login, "login:lock:"+login, "forgot:login:"+login)
	}
	return keys
}

// adminUserJSON extends userJSON with the user's current rate-limit state
// so the admin console can offer a release.
func (h *Handlers) adminUserJSON(u domain.User, groups []string, isAdmin bool) map[string]any {
	m := userJSON(u, groups, isAdmin)
	wait := h.limiter.BlockedFor(userLimitKeys(u)...)
	m["rate_limited"] = wait > 0
	m["rate_limit_retry_after"] = int(wait.Seconds())
	return m
}

// handleAdminReleaseRateLimit clears a user's rate-limit windows and
// lockouts. Limiter state lives in process memory, so with several
// replicas it only reaches the pod that served this request. The
// release is audited before it takes effect (fail-closed).
func (h *Handlers) handleAdminReleaseRateLimit(w http.ResponseWriter, req *http.Request) {
	actor := mustUser(req.Context())
	targetID, err := uuid.Parse(req.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	target, err := h.users.GetUser(req.Context(), targetID)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	if err := h.audits.Record(req.Context(), domain.AuditEntry{
		ActorUserID: &actor.ID, Method: domain.MethodPassword, Result: domain.ResultSuccess,
		IP: clientIP(req),
		Detail: map[string]any{
			"action":         usecaseaudit.ActionRateLimitRelease,
			"target_user_id": target.ID.String(),
		},
	}); err != nil {
		h.writeError(w, req, err)
		return
	}
	h.limiter.Release(userLimitKeys(target)...)
	w.WriteHeader(http.StatusNoContent)
}
