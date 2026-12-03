package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-openapi/runtime"
	"github.com/go-openapi/runtime/middleware"
	"github.com/go-openapi/strfmt"
	"github.com/loxilb-io/loxilb/api/restapi/operations/ai"
	cmn "github.com/loxilb-io/loxilb/common"
)

type mcpConfigHook struct {
	cmn.NetHookInterface
	provider   cmn.MCPAuthzProviderConfig
	credential cmn.MCPCredentialWrite
	putErr     error
}

func (h *mcpConfigHook) NetMCPAuthzProviderPut(p cmn.MCPAuthzProviderConfig, _ bool) error {
	h.provider = p
	return h.putErr
}

func (h *mcpConfigHook) NetMCPCredentialPut(c cmn.MCPCredentialWrite) error {
	h.credential = c
	return h.putErr
}

func (h *mcpConfigHook) NetMCPAuthzProviderList() ([]cmn.MCPAuthzProviderRead, error) {
	if h.provider.Name == "" {
		return nil, nil
	}
	return []cmn.MCPAuthzProviderRead{{MCPAuthzProviderConfig: h.provider, State: cmn.MCPReady}}, nil
}

func (h *mcpConfigHook) NetMCPAuthzProviderDelete(name string) error {
	if h.provider.Name != name {
		return &cmn.MCPConfigNotFound{Resource: "mcpauthzprovider", Name: name}
	}
	h.provider = cmn.MCPAuthzProviderConfig{}
	return nil
}

func mcpTestRequest(body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	return req.WithContext(WithRawLoadbalancerBody(req.Context(), []byte(body)))
}

func mcpTestResponse(res middleware.Responder) *httptest.ResponseRecorder {
	out := httptest.NewRecorder()
	res.WriteResponse(out, runtime.JSONProducer())
	return out
}

func TestMCPConfig1GeneratedBindingAndPresence(t *testing.T) {
	old := ApiHooks
	stub := &mcpConfigHook{}
	ApiHooks = stub
	t.Cleanup(func() { ApiHooks = old })
	route := &middleware.MatchedRoute{Consumer: runtime.JSONConsumer()}
	route.Formats = strfmt.Default
	base := `{"name":"provider","jwt_auth_profile":"jwt","token_endpoint":"https://idp.example.test/token?q=fixture","audience":"aud","resource_server":"api"`
	for _, test := range []struct {
		suffix string
		status int
		ttl    int32
	}{
		{`}`, 200, 30},
		{`,"snapshot_ttl_sec":0}`, 200, 0},
		{`,"snapshot_ttl_sec":45}`, 200, 45},
		{`,"snapshot_ttl_sec":null}`, 400, 45},
	} {
		params := ai.NewPostConfigAiMcpauthzproviderParams()
		if err := params.BindRequest(mcpTestRequest(base+test.suffix), route); err != nil {
			t.Fatal(err)
		}
		response := mcpTestResponse(ConfigPostMCPAuthzProvider(params, nil))
		if response.Code != test.status || stub.provider.SnapshotTTL != test.ttl {
			t.Fatalf("provider status=%d ttl=%d", response.Code, stub.provider.SnapshotTTL)
		}
	}
	for _, suffix := range []string{`,"snapshot_ttl_sec":-1}`, `,"snapshot_ttl_sec":46}`, `,"snapshot_ttl_sec":"0"}`} {
		params := ai.NewPostConfigAiMcpauthzproviderParams()
		if err := params.BindRequest(mcpTestRequest(base+suffix), route); err == nil {
			t.Fatal("invalid TTL bound")
		}
	}
	status := mcpTestResponse(ConfigGetMCPAuthzProvider(ai.GetConfigAiMcpauthzproviderNameParams{Name: "provider"}, nil))
	var item cmn.MCPAuthzProviderRead
	if err := json.Unmarshal(status.Body.Bytes(), &item); err != nil || status.Code != 200 || item.State != "ready" {
		t.Fatalf("invalid item read status %d: %v", status.Code, err)
	}
	res := mcpTestResponse(ConfigDeleteMCPAuthzProvider(ai.DeleteConfigAiMcpauthzproviderNameParams{Name: "provider"}, nil))
	if res.Code != 200 {
		t.Fatalf("delete status %d", res.Code)
	}
	res = mcpTestResponse(ConfigGetMCPAuthzProviderAll(ai.GetConfigAiMcpauthzproviderAllParams{}, nil))
	if strings.TrimSpace(res.Body.String()) != `{"mcpAuthzProviderAttr":[]}` {
		t.Fatal("empty collection must be an array")
	}
	res = mcpTestResponse(ConfigGetMCPAuthzProvider(ai.GetConfigAiMcpauthzproviderNameParams{Name: "provider"}, nil))
	if res.Code != 404 || !strings.Contains(res.Body.String(), `mcpauthzprovider \"provider\" not found`) {
		t.Fatalf("missing provider returned %d", res.Code)
	}
}

func TestMCPConfig1CredentialBodyAndErrorEnvelope(t *testing.T) {
	old := ApiHooks
	stub := &mcpConfigHook{}
	ApiHooks = stub
	t.Cleanup(func() { ApiHooks = old })
	route := &middleware.MatchedRoute{Consumer: runtime.JSONConsumer()}
	route.Formats = strfmt.Default
	for _, tc := range []struct {
		body   string
		status int
		want   *string
	}{
		{`{"name":"fixture","type":"static-bearer"}`, 200, nil},
		{`{"name":"fixture","type":"static-bearer","bearer":""}`, 200, new(string)},
		{`{"name":"fixture","type":"static-bearer","bearer":null}`, 400, new(string)},
	} {
		params := ai.NewPostConfigAiMcpupstreamcredentialParams()
		if err := params.BindRequest(mcpTestRequest(tc.body), route); err != nil {
			t.Fatal(err)
		}
		res := mcpTestResponse(ConfigPostMCPCredential(params, nil))
		if res.Code != tc.status || (stub.credential.Bearer == nil) != (tc.want == nil) {
			t.Fatalf("credential presence or null result incorrect: %d", res.Code)
		}
	}
	stub.putErr = cmn.NewConflictError("fixture dependency")
	p := ai.NewPostConfigAiMcpupstreamcredentialParams()
	if err := p.BindRequest(mcpTestRequest(`{"name":"fixture","type":"static-bearer"}`), route); err != nil {
		t.Fatal(err)
	}
	res := mcpTestResponse(ConfigPostMCPCredential(p, nil))
	var payload struct {
		Code            int
		Message, Result string
	}
	if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil || res.Code != 409 || payload.Code != 409 ||
		payload.Message != "Resource conflict: Resource already exists OR dependency not found" || payload.Result != "fixture dependency" {
		t.Fatalf("conflict response incorrect: code=%d err=%v", res.Code, err)
	}
}
