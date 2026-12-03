package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"

	"github.com/loxilb-io/loxilb/api/restapi/operations/ai"
	cmn "github.com/loxilb-io/loxilb/common"
)

func mcpAPIError(err error) middleware.Responder {
	var missing *cmn.MCPConfigNotFound
	switch {
	case errors.As(err, &missing):
		return errorResponseWithCode(http.StatusNotFound, err.Error())
	case errors.Is(err, cmn.ErrMCPSecretStore):
		return errorResponseWithCode(http.StatusInternalServerError, err.Error())
	default:
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	}
}

func mcpMutationResult(err error) middleware.Responder {
	if err != nil {
		return mcpAPIError(err)
	}
	return &ResultResponse{Result: "Success"}
}

// Generated binding runs first. The raw fields preserve zero, empty, and
// null when the generated optional scalars cannot represent the distinction.
func mcpInput[T any](r *http.Request, bound any, dst *T, fieldsWithPresence ...string) error {
	var raw []byte
	if r != nil {
		raw = rawLoadbalancerBodyFromContext(r.Context())
	}
	if len(raw) == 0 {
		raw, _ = json.Marshal(bound)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return &cmn.RuleArgumentError{Err: fmt.Errorf("invalid MCP resource body")}
	}
	for _, field := range fieldsWithPresence {
		if bytes.Equal(bytes.TrimSpace(fields[field]), []byte("null")) {
			return &cmn.RuleArgumentError{Err: fmt.Errorf("%s must not be null", field)}
		}
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return &cmn.RuleArgumentError{Err: fmt.Errorf("invalid MCP resource body")}
	}
	return nil
}

func mcpReadResponse(value any) middleware.Responder {
	return CustomResponder(func(w http.ResponseWriter, p runtime.Producer) {
		w.WriteHeader(http.StatusOK)
		_ = p.Produce(w, value)
	})
}

func mcpList[T any](field string, get func() ([]T, error)) middleware.Responder {
	items, err := get()
	if err != nil {
		return mcpAPIError(err)
	}
	if items == nil {
		items = []T{}
	}
	return mcpReadResponse(map[string][]T{field: items})
}

func mcpItem[T any](resource, name string, get func() ([]T, error), getName func(T) string) middleware.Responder {
	items, err := get()
	if err != nil {
		return mcpAPIError(err)
	}
	i := slices.IndexFunc(items, func(item T) bool { return getName(item) == name })
	if i == -1 {
		return mcpAPIError(&cmn.MCPConfigNotFound{Resource: resource, Name: name})
	}
	return mcpReadResponse(items[i])
}

func ConfigPostMCPAuthzProvider(p ai.PostConfigAiMcpauthzproviderParams, _ interface{}) middleware.Responder {
	input := cmn.DefaultMCPAuthzProvider()
	if err := mcpInput(p.HTTPRequest, p.Attr, &input, "name", "type", "jwt_auth_profile", "token_endpoint", "audience", "resource_server", "ca_path",
		"snapshot_ttl_sec", "lookup_timeout_ms", "max_concurrent_lookups", "max_pending", "max_snapshots", "max_resources", "max_response_bytes"); err != nil {
		return mcpAPIError(err)
	}
	return mcpMutationResult(ApiHooks.NetMCPAuthzProviderPut(input, false))
}

func ConfigGetMCPAuthzProviderAll(_ ai.GetConfigAiMcpauthzproviderAllParams, _ interface{}) middleware.Responder {
	return mcpList("mcpAuthzProviderAttr", ApiHooks.NetMCPAuthzProviderList)
}

func ConfigGetMCPAuthzProvider(p ai.GetConfigAiMcpauthzproviderNameParams, _ interface{}) middleware.Responder {
	return mcpItem("mcpauthzprovider", p.Name, ApiHooks.NetMCPAuthzProviderList,
		func(item cmn.MCPAuthzProviderRead) string { return item.Name })
}

func ConfigDeleteMCPAuthzProvider(p ai.DeleteConfigAiMcpauthzproviderNameParams, _ interface{}) middleware.Responder {
	return mcpMutationResult(ApiHooks.NetMCPAuthzProviderDelete(p.Name))
}

func ConfigPostMCPProfile(p ai.PostConfigAiMcpprofileParams, _ interface{}) middleware.Responder {
	var input cmn.MCPProfileConfig
	if err := mcpInput(p.HTTPRequest, p.Attr, &input, "name", "authz_provider", "resource", "tool_scopes", "upstream_credential", "description"); err != nil {
		return mcpAPIError(err)
	}
	return mcpMutationResult(ApiHooks.NetMCPProfilePut(input))
}

func ConfigGetMCPProfileAll(_ ai.GetConfigAiMcpprofileAllParams, _ interface{}) middleware.Responder {
	return mcpList("mcpProfileAttr", ApiHooks.NetMCPProfileList)
}

func ConfigGetMCPProfile(p ai.GetConfigAiMcpprofileNameParams, _ interface{}) middleware.Responder {
	return mcpItem("mcpprofile", p.Name, ApiHooks.NetMCPProfileList,
		func(item cmn.MCPProfileRead) string { return item.Name })
}

func ConfigDeleteMCPProfile(p ai.DeleteConfigAiMcpprofileNameParams, _ interface{}) middleware.Responder {
	return mcpMutationResult(ApiHooks.NetMCPProfileDelete(p.Name))
}

func ConfigPostMCPCredential(p ai.PostConfigAiMcpupstreamcredentialParams, _ interface{}) middleware.Responder {
	var input cmn.MCPCredentialWrite
	if err := mcpInput(p.HTTPRequest, p.Attr, &input, "name", "type", "token_endpoint", "client_id", "scope", "ca_path", "client_secret", "bearer"); err != nil {
		return mcpAPIError(err)
	}
	return mcpMutationResult(ApiHooks.NetMCPCredentialPut(input))
}

func ConfigGetMCPCredentialAll(_ ai.GetConfigAiMcpupstreamcredentialAllParams, _ interface{}) middleware.Responder {
	return mcpList("mcpUpstreamCredentialAttr", ApiHooks.NetMCPCredentialList)
}

func ConfigGetMCPCredential(p ai.GetConfigAiMcpupstreamcredentialNameParams, _ interface{}) middleware.Responder {
	return mcpItem("mcpupstreamcredential", p.Name, ApiHooks.NetMCPCredentialList,
		func(item cmn.MCPCredentialRead) string { return item.Name })
}

func ConfigDeleteMCPCredential(p ai.DeleteConfigAiMcpupstreamcredentialNameParams, _ interface{}) middleware.Responder {
	return mcpMutationResult(ApiHooks.NetMCPCredentialDelete(p.Name))
}
