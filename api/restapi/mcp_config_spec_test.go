package restapi

import (
	"encoding/json"
	"testing"
)

func TestMCPConfig1GeneratedManagementContract(t *testing.T) {
	wired := wiredHandlers(t)
	for name, raw := range map[string]json.RawMessage{"embedded": SwaggerJSON, "flattened": FlatSwaggerJSON} {
		t.Run(name, func(t *testing.T) {
			var spec struct {
				Paths       map[string]map[string]json.RawMessage
				Definitions map[string]struct {
					Properties map[string]map[string]any
				}
				Security []map[string][]string
			}
			if err := json.Unmarshal(raw, &spec); err != nil {
				t.Fatal(err)
			}
			if len(spec.Security) == 0 {
				t.Fatal("missing inherited management security")
			}
			for _, pair := range []struct{ path, op string }{
				{"mcpauthzprovider", "Mcpauthzprovider"},
				{"mcpprofile", "Mcpprofile"},
				{"mcpupstreamcredential", "Mcpupstreamcredential"},
			} {
				base := "/config/ai/" + pair.path
				for _, want := range []struct{ path, method, op string }{
					{base, "post", "PostConfigAi" + pair.op},
					{base, "get", "GetConfigAi" + pair.op + "All"},
					{base + "/{name}", "get", "GetConfigAi" + pair.op + "Name"},
					{base + "/{name}", "delete", "DeleteConfigAi" + pair.op + "Name"},
				} {
					var op struct {
						OperationID string
						Security    json.RawMessage
					}
					if err := json.Unmarshal(spec.Paths[want.path][want.method], &op); err != nil ||
						op.OperationID == "" || len(op.Security) != 0 || wired[want.op] == "" {
						t.Errorf("%s %s binding/security missing: %v", want.method, want.path, err)
					}
				}
			}
			write := spec.Definitions["MCPUpstreamCredentialWrite"].Properties
			read := spec.Definitions["MCPUpstreamCredentialRead"].Properties
			for _, secret := range []string{"client_secret", "bearer"} {
				if write[secret]["x-write-only"] != true || read[secret] != nil {
					t.Errorf("%s must be write-only", secret)
				}
			}
			scope := spec.Definitions["MCPProfileWrite"].Properties["tool_scopes"]
			if scope["maxProperties"] != float64(64) {
				t.Errorf("tool_scopes maximum missing")
			}
			ttl := spec.Definitions["MCPAuthzProviderWrite"].Properties["snapshot_ttl_sec"]
			if ttl["minimum"] != float64(0) || ttl["maximum"] != float64(45) || ttl["default"] != float64(30) {
				t.Errorf("TTL contract lost during generation: %v", ttl)
			}
		})
	}
}
