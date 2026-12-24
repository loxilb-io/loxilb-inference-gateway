/*
 * Copyright (c) 2022-2025 NetLOX Inc
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at:
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * AI Gateway - API key lifecycle REST API handlers
 */
package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	tk "github.com/loxilb-io/loxilb/internal/tk"

	"github.com/loxilb-io/loxilb/api/models"
	aiops "github.com/loxilb-io/loxilb/api/restapi/operations/ai"
	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/aikey"
	"github.com/loxilb-io/loxilb/pkg/audit"
)

// keyStoreFailure gives a key-store condition the status and the wording it
// must be answered with, or nil when err is about something else.
//
// The conditions are told apart on the wire because they ask the operator
// for different things. "Unconfigured" means no store was ever named, and the
// fix is a --aikey-db-host; "unavailable" means one was named and was never
// reached for this request, so nothing was written and a retry is safe; both
// are 503: the routes are registered either way, so neither is a 501, and
// neither is a fault in the gateway, so neither is a 500.
//
// "Outcome unknown" is the third condition and the one that must not be
// confused with the other two: the write was handed to the store and the
// store did not answer within the budget. The server may still apply it
// when it resumes. That is 504 with its own code, no Retry-After, and the
// instruction to read the resource back before retrying -- a 503 here
// would invite the retry that creates the duplicate.
func keyStoreFailure(err error) *ErrorResponse {
	switch {
	case errors.Is(err, cmn.ErrStoreOutcomeUnknown):
		return errorResponseWithCode(http.StatusGatewayTimeout, keyStoreOutcomeUnknownCode)
	case errors.Is(err, cmn.ErrKeyStoreUnconfigured):
		return errorResponseWithCode(http.StatusServiceUnavailable, "ai_key_store_unconfigured")
	case errors.Is(err, cmn.ErrDBUnavailable):
		return errorResponseWithCode(http.StatusServiceUnavailable, "ai_key_store_unavailable")
	}
	return nil
}

// keyAlreadyDeliveredCode is the 409 a retried create answers once the key
// it converged on has authenticated: the secret in use is not rotated and a
// second one is not minted. The body names the key_id to read back.
const keyAlreadyDeliveredCode = "api_key_already_delivered"

// keyStoreOutcomeUnknownCode is the error code of a write the key store may
// still apply. The status and the code are the documented contract of every
// write endpoint on this plane (swagger: the 504 response).
const keyStoreOutcomeUnknownCode = "ai_key_store_outcome_unknown"

// writeKeyStoreFailure is keyStoreFailure for the raw-handler arm, which does
// not go through the generated responder chain.
func writeKeyStoreFailure(w http.ResponseWriter, err error) bool {
	resp := keyStoreFailure(err)
	if resp == nil {
		return false
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(int(resp.Payload.Code))
	json.NewEncoder(w).Encode(map[string]string{"error": resp.Payload.Message}) //nolint:errcheck
	return true
}

// ConfigPostAIApikey - POST /config/ai/apikey
// Creates a new API key for a tenant. Returns the raw key exactly once.
func ConfigPostAIApikey(params aiops.PostConfigAiApikeyParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AIApikey %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	req := params.Body
	if req == nil || req.TenantID == nil || strings.TrimSpace(*req.TenantID) == "" {
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage("tenant_id is required")}
	}

	entry := cmn.ApiKeyEntry{
		TenantID: *req.TenantID,
		Name:     req.Name,
		// Caller-supplied key material, when present. The store validates its
		// length and charset and keeps only the hash; this handler must not log
		// it, and the response below does not echo it.
		ApiKey:        req.APIKey,
		AllowedModels: req.AllowedModels,
		RateLimitRPS:  int(req.RateLimitRps),
		BurstSize:     int(req.BurstSize),
		TokensPerMin:  int(req.TokensPerMin),
		Enabled:       true, // default to enabled
		AIClassPolicy: cmn.AIClassPolicy{
			PriorityClass:     req.PriorityClass,
			DefaultObjective:  req.DefaultObjective,
			AllowedObjectives: req.AllowedObjectives,
		},
	}
	// Allow caller to explicitly disable the key at creation time
	if req.Enabled != nil {
		entry.Enabled = *req.Enabled
	}
	// The idempotency handle: the body field, else the Idempotency-Key
	// header. A retry with the same handle converges on one row (see the
	// swagger description and the store's CreateKey).
	entry.ClientOpID = strings.TrimSpace(req.ClientOpID)
	if entry.ClientOpID == "" && params.IdempotencyKey != nil {
		entry.ClientOpID = strings.TrimSpace(*params.IdempotencyKey)
	}
	if entry.ClientOpID != "" {
		opID := entry.ClientOpID
		AuditDetail(params.HTTPRequest, func(d *audit.MgmtDetail) { d.Tenant, d.ClientOpID = *req.TenantID, opID })
	} else {
		AuditDetail(params.HTTPRequest, func(d *audit.MgmtDetail) { d.Tenant = *req.TenantID })
	}
	// Guard against both Go zero time (0001-01-01) and strfmt's Unix-epoch sentinel
	// (1970-01-01T00:00:00Z) returned by ParseDateTime(""). Only treat a future
	// timestamp as a real expiry.
	expiresAt := time.Time(req.ExpiresAt)
	if !expiresAt.IsZero() && !expiresAt.Equal(time.Unix(0, 0).UTC()) {
		entry.ExpiresAt = &expiresAt
	}

	created, err := ApiHooks.NetAPIKeyCreate(params.HTTPRequest.Context(), entry)
	if err != nil {
		tk.LogIt(tk.LogError, "[AIApikey] Failed to create API key for tenant %s: %v\n", *req.TenantID, err)
		if resp := keyStoreFailure(err); resp != nil {
			return resp
		}
		var delivered *aikey.KeyAlreadyDeliveredError
		if errors.As(err, &delivered) {
			resp := errorResponseWithCode(http.StatusConflict, keyAlreadyDeliveredCode)
			resp.Payload.Result = "key " + delivered.KeyID + " has already authenticated; its secret cannot be delivered again. Read the key back; delete and recreate it to issue a new secret"
			return resp
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	// raw key must never be logged. It is also empty when the caller supplied
	// the key material: echoing a value the caller already holds would put it
	// into response logs and API traces for no benefit.
	rawKey, keyID := created.RawKey, created.KeyID
	return aiops.NewPostConfigAiApikeyCreated().WithPayload(&models.APIKeyCreateResponse{
		RawKey: &rawKey,
		KeyID:  &keyID,
		Reused: created.Reused,
	})
}

// ConfigGetAIApikeys - GET /config/ai/apikey
// Lists API keys. Filters by tenant_id when provided; returns all keys when omitted.
func ConfigGetAIApikeys(params aiops.GetConfigAiApikeyParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AIApikey %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	tenantID := ""
	if params.TenantID != nil {
		tenantID = *params.TenantID
	}

	keys, err := ApiHooks.NetAPIKeyList(params.HTTPRequest.Context(), tenantID)
	if err != nil {
		tk.LogIt(tk.LogError, "[AIApikey] Failed to list API keys (tenant=%q): %v\n", tenantID, err)
		if resp := keyStoreFailure(err); resp != nil {
			return resp
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	result := make([]*models.APIKeySummary, 0, len(keys))
	for _, k := range keys {
		summary := apiKeySummaryToModel(k)
		result = append(result, summary)
	}
	// A listing-class read records how many keys were listed and for which
	// tenant, never a key.
	count := len(keys)
	AuditDetail(params.HTTPRequest, func(d *audit.MgmtDetail) { d.Count, d.Tenant = count, tenantID })

	return aiops.NewGetConfigAiApikeyOK().WithPayload(result)
}

// ConfigGetAIApikeyByID - GET /config/ai/apikey/{key_id}
// Returns metadata for a single API key.
func ConfigGetAIApikeyByID(params aiops.GetConfigAiApikeyKeyIDParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AIApikey %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	key, err := ApiHooks.NetAPIKeyGet(params.HTTPRequest.Context(), params.KeyID)
	if err != nil {
		tk.LogIt(tk.LogError, "[AIApikey] Failed to get API key %s: %v\n", params.KeyID, err)
		if resp := keyStoreFailure(err); resp != nil {
			return resp
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}
	tenantID := key.TenantID
	AuditDetail(params.HTTPRequest, func(d *audit.MgmtDetail) { d.Count, d.Tenant = 1, tenantID })

	return aiops.NewGetConfigAiApikeyKeyIDOK().WithPayload(apiKeySummaryToModel(*key))
}

// ConfigDeleteAIApikey - DELETE /config/ai/apikey/{key_id}
// Permanently deletes an API key (hard delete); cache eviction completes before
// the response is sent, and a subsequent GET returns 404. To disable a key
// reversibly while keeping it visible, PATCH enabled=false instead.
func ConfigDeleteAIApikey(params aiops.DeleteConfigAiApikeyKeyIDParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AIApikey %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	if err := ApiHooks.NetAPIKeyDelete(params.HTTPRequest.Context(), params.KeyID); err != nil {
		tk.LogIt(tk.LogError, "[AIApikey] Failed to delete API key %s: %v\n", params.KeyID, err)
		if resp := keyStoreFailure(err); resp != nil {
			return resp
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	return aiops.NewDeleteConfigAiApikeyKeyIDNoContent()
}

// ConfigPatchAIApikey - PATCH /config/ai/apikey/{key_id}
// Updates allowed_models and/or enabled for an existing API key.
// This is a raw HTTP handler (not swagger-generated) wired via setupGlobalMiddleware.
func ConfigPatchAIApikey(w http.ResponseWriter, r *http.Request, keyID string) {
	tk.LogIt(tk.LogTrace, "api: AIApikey PATCH API called by IP: %s, keyID: %s\n",
		r.RemoteAddr, keyID)

	if strings.TrimSpace(keyID) == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "key_id is required"})
		return
	}

	var body struct {
		AllowedModels []string `json:"allowed_models"`
		Enabled       *bool    `json:"enabled"`
		// The PATCH gap fix: the three rate-limit fields were settable at
		// creation and then frozen, so changing a limit meant recycling the
		// key — invalidating a credential clients were still holding. nil
		// (absent) leaves a field untouched; 0 is an explicit "no limit".
		RateLimitRPS *int `json:"rate_limit_rps"`
		BurstSize    *int `json:"burst_size"`
		TokensPerMin *int `json:"tokens_per_min"`
		// The class fields: absent leaves a field as it is, an empty
		// value clears it.
		PriorityClass     *string   `json:"priority_class"`
		DefaultObjective  *string   `json:"default_objective"`
		AllowedObjectives *[]string `json:"allowed_objectives"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "invalid request body"})
		return
	}

	// A PATCH that names no field this handler recognises is not a no-op to be
	// waved through — it is a request that cannot have meant anything.
	//
	// Without this guard the handler fell through every branch and answered
	// 204. Two ways that lies to a client: a misspelled field
	// ("ratelimit_rps" for "rate_limit_rps") was reported as a successful
	// update that never happened, and 204 on PATCH asserts the resource
	// exists — so `PATCH /config/ai/apikey/no-such-key {}` answered 204 for a
	// key that is absent, and a provisioning loop of "patch, create on 404"
	// would never create. Both were confirmed live before this was written.
	classPatch := cmn.AIClassPatch{PriorityClass: body.PriorityClass,
		DefaultObjective: body.DefaultObjective, AllowedObjectives: body.AllowedObjectives}
	if body.AllowedModels == nil && body.Enabled == nil &&
		body.RateLimitRPS == nil && body.BurstSize == nil && body.TokensPerMin == nil &&
		classPatch.IsZero() {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error": "no patchable field supplied: name at least one of " +
				"allowed_models, enabled, rate_limit_rps, burst_size, tokens_per_min, " +
				"priority_class, default_objective, allowed_objectives"})
		return
	}

	writePatchErr := func(err error) {
		tk.LogIt(tk.LogError, "[AIApikey] Failed to patch API key %s: %v\n", keyID, err)
		if writeKeyStoreFailure(w, err) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		status := http.StatusInternalServerError
		var invalid *cmn.ValidationError
		// Same reason notFoundErr stopped matching on wording: a status code
		// must not depend on how an error happens to be phrased.
		if notFoundErr(err) {
			status = http.StatusNotFound
		} else if errors.As(err, &invalid) {
			status = http.StatusBadRequest
		}
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
	}

	// Every field the body names goes to the store as one write with one
	// outcome; a PATCH is never left half-applied by a stall between its
	// statements.
	if err := ApiHooks.NetAPIKeyPatch(r.Context(), keyID, cmn.ApiKeyPatch{
		AllowedModels: body.AllowedModels, Enabled: body.Enabled,
		RateLimitRPS: body.RateLimitRPS, BurstSize: body.BurstSize, TokensPerMin: body.TokensPerMin,
		Class: classPatch,
	}); err != nil {
		writePatchErr(err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// ConfigPostAITenantRateLimit - POST /config/ai/tenant/ratelimit
// Upserts the per-tenant rate limit configuration.
func ConfigPostAITenantRateLimit(params aiops.PostConfigAiTenantRatelimitParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AITenantRateLimit %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	body := params.Body
	if body == nil || body.TenantID == nil {
		return &ErrorResponse{Payload: ResultErrorResponseErrorMessage("tenant_id is required")}
	}

	modelLimits := make([]cmn.TenantModelRateLimit, 0, len(body.ModelLimits))
	for _, ml := range body.ModelLimits {
		if ml == nil || ml.Model == "" {
			return &ErrorResponse{Payload: ResultErrorResponseErrorMessage("model_limits entries require a model name")}
		}
		modelLimits = append(modelLimits, cmn.TenantModelRateLimit{
			Model:        ml.Model,
			TokensPerMin: int(ml.TokensPerMin),
		})
	}

	// The class fields and the limits are two writes that do not touch each
	// other. The limits are written as before, omission meaning zero, unless
	// the body is about the class alone: it names a class field and carries
	// no limit at all. Such a body leaves the tenant's limits as they are.
	classPatch := cmn.AIClassPatch{PriorityClass: body.PriorityClass, DefaultObjective: body.DefaultObjective}
	if body.AllowedObjectives != nil {
		classPatch.AllowedObjectives = &body.AllowedObjectives
	}
	classOnly := !classPatch.IsZero() && body.Rps == 0 && body.TokensPerMin == 0 &&
		body.BurstPct == 0 && len(modelLimits) == 0

	// The class is checked before the limits are written, with the check
	// the store applies to it: a body whose class is refused writes nothing.
	if _, err := aikey.ValidateClassPolicy(classPatch.Apply(cmn.AIClassPolicy{})); err != nil {
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	if !classOnly {
		if err := ApiHooks.NetTenantRateLimitSet(params.HTTPRequest.Context(), *body.TenantID, int(body.Rps), int(body.TokensPerMin), int(body.BurstPct), modelLimits); err != nil {
			tk.LogIt(tk.LogError, "[AITenantRateLimit] Failed to set rate limit for tenant %s: %v\n", *body.TenantID, err)
			if resp := keyStoreFailure(err); resp != nil {
				return resp
			}
			return &ErrorResponse{Payload: ResultErrorResponseError(err)}
		}
	}
	if !classPatch.IsZero() {
		if err := ApiHooks.NetTenantClassPatch(params.HTTPRequest.Context(), *body.TenantID, classPatch); err != nil {
			tk.LogIt(tk.LogError, "[AITenantRateLimit] Failed to set class of tenant %s: %v\n", *body.TenantID, err)
			if resp := keyStoreFailure(err); resp != nil {
				return resp
			}
			return &ErrorResponse{Payload: ResultErrorResponseError(err)}
		}
	}

	return aiops.NewPostConfigAiTenantRatelimitNoContent()
}

// ConfigGetAITenantRateLimit - GET /config/ai/tenant/ratelimit/{tenant_id}
// Returns the current rate limit configuration for a tenant.
func ConfigGetAITenantRateLimit(params aiops.GetConfigAiTenantRatelimitTenantIDParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: AITenantRateLimit %s API called by IP: %s. url: %s\n",
		params.HTTPRequest.Method, params.HTTPRequest.RemoteAddr, params.HTTPRequest.URL)

	entry, err := ApiHooks.NetTenantRateLimitGet(params.HTTPRequest.Context(), params.TenantID)
	if err != nil {
		tk.LogIt(tk.LogError, "[AITenantRateLimit] Failed to get rate limit for tenant %s: %v\n", params.TenantID, err)
		if resp := keyStoreFailure(err); resp != nil {
			return resp
		}
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}

	tenantID := entry.TenantID
	result := &models.TenantRateLimitEntry{
		TenantID:     &tenantID,
		Rps:          int64(entry.RPS),
		TokensPerMin: int64(entry.TokensPerMin),
		BurstPct:     int64(entry.BurstPct),
		UpdatedAt:    strfmt.DateTime(entry.UpdatedAt),

		PriorityClass:     entry.PriorityClass,
		DefaultObjective:  entry.DefaultObjective,
		AllowedObjectives: entry.AllowedObjectives,
	}
	for _, ml := range entry.ModelLimits {
		result.ModelLimits = append(result.ModelLimits, &models.TenantModelRateLimit{
			Model:        ml.Model,
			TokensPerMin: int64(ml.TokensPerMin),
		})
	}

	return aiops.NewGetConfigAiTenantRatelimitTenantIDOK().WithPayload(result)
}

// apiKeySummaryToModel converts a cmn.ApiKeySummary to the API model.
func apiKeySummaryToModel(k cmn.ApiKeySummary) *models.APIKeySummary {
	summary := &models.APIKeySummary{
		KeyID:         k.KeyID,
		TenantID:      k.TenantID,
		Name:          k.Name,
		AllowedModels: k.AllowedModels,
		RateLimitRps:  int64(k.RateLimitRPS),
		BurstSize:     int64(k.BurstSize),
		TokensPerMin:  int64(k.TokensPerMin),
		CreatedAt:     strfmt.DateTime(k.CreatedAt),
		// the schema marks enabled required, so the generated field is a
		// pointer; k is a by-value copy, so its address is stable here
		Enabled: &k.Enabled,

		PriorityClass:     k.PriorityClass,
		DefaultObjective:  k.DefaultObjective,
		AllowedObjectives: k.AllowedObjectives,
		ClientOpID:        k.ClientOpID,
	}
	if k.ExpiresAt != nil {
		summary.ExpiresAt = strfmt.DateTime(*k.ExpiresAt)
	}
	return summary
}
