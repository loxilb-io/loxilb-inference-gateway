package handler

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	"github.com/loxilb-io/loxilb/api/restapi/operations/ai"
	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/snapshot"
)

type mcpFollowupHooks struct {
	mcpConfigHook
	profile        cmn.MCPProfileRead
	credentialRead cmn.MCPCredentialRead
}

func (h *mcpFollowupHooks) NetMCPProfilePut(p cmn.MCPProfileConfig) error {
	if h.putErr != nil {
		return h.putErr
	}
	h.profile = cmn.MCPProfileRead{MCPProfileConfig: p, ID: 1, Version: h.profile.Version + 1, ReferencedBy: []string{}}
	return nil
}

func (h *mcpFollowupHooks) NetMCPProfileList() ([]cmn.MCPProfileRead, error) {
	if h.profile.Name == "" {
		return nil, nil
	}
	return []cmn.MCPProfileRead{h.profile}, nil
}

func (h *mcpFollowupHooks) NetMCPProfileDelete(name string) error {
	if name != h.profile.Name {
		return &cmn.MCPConfigNotFound{Resource: "mcpprofile", Name: name}
	}
	h.profile = cmn.MCPProfileRead{}
	return nil
}

func (h *mcpFollowupHooks) NetMCPCredentialPut(p cmn.MCPCredentialWrite) error {
	if h.putErr != nil {
		return h.putErr
	}
	h.credentialRead = cmn.MCPCredentialRead{
		MCPCredentialMetadata: cmn.MCPCredentialMetadata{Name: p.Name, Type: p.Type},
		State:                 cmn.MCPReady, SecretDigest: "0123456789abcdef",
	}
	if p.Scope != nil {
		h.credentialRead.Scope = *p.Scope
	}
	h.credential = p
	return nil
}

func (h *mcpFollowupHooks) NetMCPCredentialList() ([]cmn.MCPCredentialRead, error) {
	if h.credentialRead.Name == "" {
		return nil, nil
	}
	return []cmn.MCPCredentialRead{h.credentialRead}, nil
}

func (h *mcpFollowupHooks) NetMCPCredentialDelete(name string) error {
	if name != h.credentialRead.Name {
		return &cmn.MCPConfigNotFound{Resource: "mcpupstreamcredential", Name: name}
	}
	h.credentialRead = cmn.MCPCredentialRead{}
	return nil
}

func TestMCPConfig1AdditionalCRUD(t *testing.T) {
	old := ApiHooks
	stub := &mcpFollowupHooks{}
	ApiHooks = stub
	t.Cleanup(func() { ApiHooks = old })
	route := &middleware.MatchedRoute{Consumer: runtime.JSONConsumer()}
	route.Formats = strfmt.Default
	postProfile := func(body string) (middleware.Responder, error) {
		p := ai.NewPostConfigAiMcpprofileParams()
		if err := p.BindRequest(mcpTestRequest(body), route); err != nil {
			return nil, err
		}
		return ConfigPostMCPProfile(p, nil), nil
	}
	postCredential := func(body string) (middleware.Responder, error) {
		p := ai.NewPostConfigAiMcpupstreamcredentialParams()
		if err := p.BindRequest(mcpTestRequest(body), route); err != nil {
			return nil, err
		}
		return ConfigPostMCPCredential(p, nil), nil
	}
	const profileBody = `{"name":"fixture","authz_provider":"one","resource":"resource","description":"old"}`
	const profileReplace = `{"name":"fixture","authz_provider":"two","resource":"resource","tool_scopes":{"list":"read"}}`
	const credBody = `{"name":"fixture","type":"oauth2-client-credentials","token_endpoint":"https://id.example.test/token","client_id":"fixture","scope":"old","client_secret":"synthetic-crud-value"}`
	const credReplace = `{"name":"fixture","type":"oauth2-client-credentials","token_endpoint":"https://id.example.test/token","client_id":"fixture"}`
	for _, tc := range []struct {
		name, array, initial, replacement string
		post                              func(string) (middleware.Responder, error)
		list, get, del                    func() middleware.Responder
	}{
		{"mcpprofile", "mcpProfileAttr", profileBody, profileReplace, postProfile,
			func() middleware.Responder { return ConfigGetMCPProfileAll(ai.GetConfigAiMcpprofileAllParams{}, nil) },
			func() middleware.Responder {
				return ConfigGetMCPProfile(ai.GetConfigAiMcpprofileNameParams{Name: "fixture"}, nil)
			},
			func() middleware.Responder {
				return ConfigDeleteMCPProfile(ai.DeleteConfigAiMcpprofileNameParams{Name: "fixture"}, nil)
			}},
		{"mcpupstreamcredential", "mcpUpstreamCredentialAttr", credBody, credReplace, postCredential,
			func() middleware.Responder {
				return ConfigGetMCPCredentialAll(ai.GetConfigAiMcpupstreamcredentialAllParams{}, nil)
			},
			func() middleware.Responder {
				return ConfigGetMCPCredential(ai.GetConfigAiMcpupstreamcredentialNameParams{Name: "fixture"}, nil)
			},
			func() middleware.Responder {
				return ConfigDeleteMCPCredential(ai.DeleteConfigAiMcpupstreamcredentialNameParams{Name: "fixture"}, nil)
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, body := range []string{tc.initial, tc.replacement} {
				r, err := tc.post(body)
				if err != nil {
					t.Fatal(err)
				}
				out := mcpTestResponse(r)
				if out.Code != 200 || strings.TrimSpace(out.Body.String()) != `{"result":"Success"}` {
					t.Fatalf("write status=%d", out.Code)
				}
			}
			out := mcpTestResponse(tc.get())
			var item map[string]any
			if err := json.Unmarshal(out.Body.Bytes(), &item); err != nil || out.Code != 200 || item["name"] != "fixture" {
				t.Fatalf("item status=%d decode=%v", out.Code, err)
			}
			if tc.name == "mcpprofile" && (item["description"] != nil || item["authz_provider"] != "two" || item["version"] != float64(2)) {
				t.Fatal("profile replacement did not use the full body")
			}
			if tc.name == "mcpupstreamcredential" && (item["scope"] != nil || item["state"] != "ready" ||
				item["secret_digest"] != "0123456789abcdef" || stub.credential.ClientSecret != nil) {
				t.Fatal("credential replacement lost omission or projection semantics")
			}
			for _, key := range []string{"client_secret", "bearer", "sealed_secret"} {
				if _, present := item[key]; present {
					t.Fatalf("GET exposes %s", key)
				}
			}
			out = mcpTestResponse(tc.list())
			var collection map[string][]json.RawMessage
			if err := json.Unmarshal(out.Body.Bytes(), &collection); err != nil || out.Code != 200 || len(collection[tc.array]) != 1 {
				t.Fatalf("list status=%d decode=%v", out.Code, err)
			}
			if out := mcpTestResponse(tc.del()); out.Code != 200 {
				t.Fatalf("delete=%d", out.Code)
			}
			out = mcpTestResponse(tc.list())
			if out.Code != 200 || strings.TrimSpace(out.Body.String()) != `{"`+tc.array+`":[]}` {
				t.Fatal("empty list did not return an empty array")
			}
			for _, op := range []func() middleware.Responder{tc.get, tc.del} {
				out = mcpTestResponse(op())
				var payload struct {
					Code            int
					Message, Result string
				}
				want := tc.name + ` "fixture" not found`
				if err := json.Unmarshal(out.Body.Bytes(), &payload); err != nil || out.Code != 404 ||
					payload.Code != 404 || payload.Result != want || payload.Message != want {
					t.Fatalf("missing item envelope: status=%d decode=%v", out.Code, err)
				}
			}
		})
	}
}

func TestMCPConfig1WireBindingParityAndErrors(t *testing.T) {
	route := &middleware.MatchedRoute{Consumer: runtime.JSONConsumer()}
	route.Formats = strfmt.Default
	validProfile := `{"name":"fixture","authz_provider":"first","resource":"fixture"`
	for _, tc := range []struct {
		name, jwt, mcp string
		wantError      bool
	}{
		{"malformed", "{", "{", true},
		{"wrong-type", `{"name":3,"issuer":"https://id.example.test"}`, `{"name":3,"authz_provider":"first","resource":"fixture"}`, true},
		{"unknown", `{"name":"fixture","issuer":"https://id.example.test","other":null}`, validProfile + `,"client_secret":null}`, false},
		{"duplicate", `{"name":"first","name":"fixture","issuer":"https://id.example.test"}`, validProfile + `,"authz_provider":"second"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jwt := ai.NewPostConfigAiJwtauthprofileParams()
			profile := ai.NewPostConfigAiMcpprofileParams()
			jwtErr := jwt.BindRequest(mcpTestRequest(tc.jwt), route)
			profileErr := profile.BindRequest(mcpTestRequest(tc.mcp), route)
			if (jwtErr != nil) != tc.wantError || (profileErr != nil) != tc.wantError {
				t.Fatalf("JWT and MCP binding differ: jwt=%v mcp=%v", jwtErr, profileErr)
			}
			if tc.name == "duplicate" && profile.Attr.AuthzProvider != "second" {
				t.Fatal("duplicate key did not take the final value")
			}
		})
	}
	for _, tc := range []struct {
		name    string
		err     error
		code    int
		message string
	}{
		{"input", &cmn.RuleArgumentError{Err: errors.New("client_secret must not be empty")}, 400, "Malformed arguments for API call"},
		{"conflict", cmn.NewConflictError(`mcpprofile "fixture" is referenced by one or more load-balancer rules`), 409, "Resource conflict: Resource already exists OR dependency not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := mcpTestResponse(mcpAPIError(tc.err))
			var payload struct {
				Code            int
				Message, Result string
			}
			if err := json.Unmarshal(out.Body.Bytes(), &payload); err != nil || out.Code != tc.code ||
				payload.Code != tc.code || payload.Message != tc.message || payload.Result != tc.err.Error() {
				t.Fatalf("status=%d body=%s", out.Code, out.Body.String())
			}
		})
	}
}

func TestMCPConfig1LBProfilePresenceOnPOST(t *testing.T) {
	old := ApiHooks
	t.Cleanup(func() { ApiHooks = old })
	for _, tc := range []struct {
		name, raw, model string
		present          bool
		wantStatus       int
	}{
		{"omit", `{}`, "", false, http.StatusOK},
		{"empty", `{"mcp_profile":""}`, "", true, http.StatusOK},
		{"name", `{"mcp_profile":"fixture"}`, "fixture", true, http.StatusOK},
		{"null", `{"mcp_profile":null}`, "", false, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newCreateParams("")
			p.Attr.ServiceArguments.McpProfile = tc.model
			p.HTTPRequest = p.HTTPRequest.WithContext(WithRawLoadbalancerBody(p.HTTPRequest.Context(),
				[]byte(`{"serviceArguments":`+tc.raw+`}`)))
			stub := &stubLbAddHook{}
			ApiHooks = stub
			out := mcpTestResponse(ConfigPostLoadbalancer(p, nil))
			if out.Code != tc.wantStatus {
				t.Fatalf("status=%d body=%s", out.Code, out.Body.String())
			}
			if tc.wantStatus == 400 {
				if stub.captured != nil || strings.Count(out.Body.String(), "mcp_profile must not be null") != 2 {
					t.Fatal("null reached hook or lost the exact error envelope")
				}
				return
			}
			if stub.captured == nil || string(stub.captured.Serv.MCPProfile) != tc.model ||
				stub.captured.Serv.MCPProfilePresent != tc.present {
				t.Fatal("profile presence was not passed to load-balancer hook")
			}
		})
	}
}

type mcpBootStatusHooks struct{ stubDiagnosticsHook }

func (*mcpBootStatusHooks) NetLbRuleGet() ([]cmn.LbRuleMod, error) { return nil, nil }

func TestMCPConfig3BootReadinessReportsSkippedListener(t *testing.T) {
	oldHooks, oldBoot := ApiHooks, snapshot.BootRestoreStateGet()
	t.Cleanup(func() { ApiHooks = oldHooks; snapshot.RecordBootRestoreState(oldBoot) })
	ApiHooks = &mcpBootStatusHooks{}
	snapshot.RecordBootRestoreState(snapshot.BootRestoreState{Profile: "compat", SnapshotFound: true, LegacyFallback: true})
	const reason = `loadbalancer listener "192.0.2.10|8443|tcp": not yet available`
	snapshot.RecordBootRuleRefusal(reason)
	req := httptest.NewRequest(http.MethodGet, "/netlox/v1/status/ready", nil)
	out := mcpTestResponse(ConfigGetStatusReady(operations.GetStatusReadyParams{HTTPRequest: req}, nil))
	var payload struct {
		Ready bool
		Boot  struct {
			Degraded bool
			Reasons  []string
		}
	}
	if err := json.Unmarshal(out.Body.Bytes(), &payload); err != nil || out.Code != 503 || payload.Ready ||
		!payload.Boot.Degraded || !slices.Contains(payload.Boot.Reasons, reason) {
		t.Fatalf("expected exact failed-listener reason in readiness: status=%d err=%v", out.Code, err)
	}
	out = mcpTestResponse(ConfigGetLoadbalancerStatus(operations.GetConfigLoadbalancerStatusParams{
		HTTPRequest: req, IPAddress: "192.0.2.10", Port: 8443, Proto: "tcp",
	}, nil))
	if out.Code != 404 {
		t.Fatalf("skipped listener exposed as an installed rule: status=%d", out.Code)
	}
}

type mcpUnavailableLBHook struct{ stubLbAddHook }

func (h *mcpUnavailableLBHook) NetLbRuleAdd(m *cmn.LbRuleMod) (int, error) {
	h.captured = m
	return -1, &cmn.RuleArgumentError{Err: errors.New("not yet available")}
}

func TestMCPConfig1LBAvailabilityWireRefusal(t *testing.T) {
	previous := ApiHooks
	hook := &mcpUnavailableLBHook{}
	ApiHooks = hook
	t.Cleanup(func() { ApiHooks = previous })
	params := newCreateParams("")
	params.Attr.ServiceArguments.McpProfile = "fixture"
	params.Attr.ServiceArguments.McpProtocolVersion = cmn.MCPManagedProtocolVersion
	params.HTTPRequest = params.HTTPRequest.WithContext(WithRawLoadbalancerBody(params.HTTPRequest.Context(),
		[]byte(`{"serviceArguments":{"mcp_profile":"fixture","mcp_protocol_version":"2025-11-25"}}`)))
	out := mcpTestResponse(ConfigPostLoadbalancer(params, nil))
	var payload struct {
		Code            int
		Message, Result string
	}
	if err := json.Unmarshal(out.Body.Bytes(), &payload); err != nil || out.Code != 400 || payload.Code != 400 ||
		payload.Message != "Malformed arguments for API call" || payload.Result != "not yet available" ||
		hook.captured == nil || hook.captured.Serv.MCPProfile != "fixture" {
		t.Fatalf("protected POST did not return the availability refusal: status=%d err=%v", out.Code, err)
	}
}
