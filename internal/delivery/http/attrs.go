package http

import (
	"net/http"

	"github.com/google/uuid"

	"github.com/identityhub/identityhub/internal/domain"
)

// ---------- admin: custom attributes ----------

func attrDefJSON(d domain.UserAttrDef) map[string]any {
	return map[string]any{
		"key": d.Key, "type": string(d.Type), "multi": d.Multi,
		"user_editable": d.UserEditable, "user_visible": d.UserVisible,
	}
}

// handleAdminListAttrDefs lists the attribute schema ordered by key.
func (h *Handlers) handleAdminListAttrDefs(w http.ResponseWriter, req *http.Request) {
	defs, err := h.users.ListAttrDefs(req.Context())
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	out := make([]any, 0, len(defs))
	for _, d := range defs {
		out = append(out, attrDefJSON(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"defs": out})
}

type adminCreateAttrDefRequest struct {
	Key          string `json:"key"`
	Type         string `json:"type"`
	Multi        bool   `json:"multi"`
	UserEditable *bool  `json:"user_editable"`
	UserVisible  *bool  `json:"user_visible"`
}

// handleAdminCreateAttrDef registers a custom attribute. Keys double as
// the wire names on LDAP, OIDC and SAML; reserved names are rejected.
// Omitted self-service flags default to admin-only edits, user-visible.
func (h *Handlers) handleAdminCreateAttrDef(w http.ResponseWriter, req *http.Request) {
	var in adminCreateAttrDefRequest
	if !decodeJSON(w, req, &in) {
		return
	}
	editable := in.UserEditable != nil && *in.UserEditable
	visible := in.UserVisible == nil || *in.UserVisible
	d, err := h.users.CreateAttrDef(req.Context(), mustUser(req.Context()).ID, domain.UserAttrDef{
		Key: in.Key, Type: domain.UserAttrType(in.Type), Multi: in.Multi,
		UserEditable: editable, UserVisible: visible,
	})
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"def": attrDefJSON(d)})
}

type adminUpdateAttrDefRequest struct {
	UserEditable *bool `json:"user_editable"`
	UserVisible  *bool `json:"user_visible"`
}

// handleAdminUpdateAttrDef replaces the self-service flags of one def.
// Key, type and multi are immutable. Omitted flags keep their value.
func (h *Handlers) handleAdminUpdateAttrDef(w http.ResponseWriter, req *http.Request) {
	key := req.PathValue("key")
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "attribute key is required"})
		return
	}
	var in adminUpdateAttrDefRequest
	if !decodeJSON(w, req, &in) {
		return
	}
	defs, err := h.users.ListAttrDefs(req.Context())
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	var current *domain.UserAttrDef
	for i, d := range defs {
		if d.Key == key {
			current = &defs[i]
			break
		}
	}
	if current == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown attribute"})
		return
	}
	editable, visible := current.UserEditable, current.UserVisible
	if in.UserEditable != nil {
		editable = *in.UserEditable
	}
	if in.UserVisible != nil {
		visible = *in.UserVisible
	}
	updated, err := h.users.UpdateAttrDef(req.Context(), mustUser(req.Context()).ID, key, editable, visible)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"def": attrDefJSON(updated)})
}

// handleAdminDeleteAttrDef drops a def; its values cascade across users.
func (h *Handlers) handleAdminDeleteAttrDef(w http.ResponseWriter, req *http.Request) {
	key := req.PathValue("key")
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "attribute key is required"})
		return
	}
	if err := h.users.DeleteAttrDef(req.Context(), mustUser(req.Context()).ID, key); err != nil {
		h.writeError(w, req, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleAdminGetUserAttrs returns one user's custom attributes as typed
// values (scalars for single-valued defs, arrays for multi-valued).
func (h *Handlers) handleAdminGetUserAttrs(w http.ResponseWriter, req *http.Request) {
	id, err := uuid.Parse(req.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	attrs, err := h.users.GetUserAttrs(req.Context(), id)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attrs": attrs})
}

// handleAdminSetUserAttrs replaces the given keys (scalar or array per
// key, null clears) and returns the user's full typed map. Unknown keys
// and type violations fail the whole write.
func (h *Handlers) handleAdminSetUserAttrs(w http.ResponseWriter, req *http.Request) {
	id, err := uuid.Parse(req.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid user id"})
		return
	}
	var in map[string]any
	if !decodeJSON(w, req, &in) {
		return
	}
	if in == nil {
		in = map[string]any{}
	}
	attrs, err := h.users.SetUserAttrs(req.Context(), mustUser(req.Context()).ID, id, in)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attrs": attrs})
}

// ---------- self-service: own custom attributes ----------

// handleGetOwnAttrs returns the session user's visible defs plus their
// typed values, so the account page can render editors in one fetch.
// Hidden defs never appear here (they still ride LDAP, OIDC and SAML).
func (h *Handlers) handleGetOwnAttrs(w http.ResponseWriter, req *http.Request) {
	me := mustUser(req.Context()).ID
	defs, err := h.users.ListOwnAttrDefs(req.Context())
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	attrs, err := h.users.GetOwnAttrs(req.Context(), me)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	out := make([]any, 0, len(defs))
	for _, d := range defs {
		out = append(out, attrDefJSON(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"defs": out, "attrs": attrs})
}

// handleSetOwnAttrs lets the session user set their own values for
// user-editable keys (scalar or array per key, null clears). Writing an
// admin-only key is forbidden; the response carries the visible map.
func (h *Handlers) handleSetOwnAttrs(w http.ResponseWriter, req *http.Request) {
	var in map[string]any
	if !decodeJSON(w, req, &in) {
		return
	}
	if in == nil {
		in = map[string]any{}
	}
	attrs, err := h.users.SetOwnAttrs(req.Context(), mustUser(req.Context()).ID, in)
	if err != nil {
		h.writeError(w, req, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"attrs": attrs})
}
