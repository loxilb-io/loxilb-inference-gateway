package loxinet

/*
#include <string.h>
#include "sockproxy_mcp_mailbox.h"

extern int32_t goMCPAuthorize(struct sp_mcp_authz_ctx *, char *, uint32_t,
                            uint8_t *, uint32_t, char *, struct sp_mcp_authz_result *);
extern uint64_t goMCPSubmit(struct sp_managed_owner *, struct sp_managed_token *,
                           struct sp_mcp_authz_ctx *, char *, uint32_t, uint8_t *,
                           uint32_t, char *);
extern void goMCPCancel(uint64_t);
extern int proxy_num_workers(void);

static inline int32_t mcp_authorize_adapter(const struct sp_mcp_authz_ctx *ctx,
        const char *bearer, uint32_t profile, const uint8_t *method, uint32_t len,
        const char *tool, struct sp_mcp_authz_result *out)
{
    return goMCPAuthorize((struct sp_mcp_authz_ctx *)ctx, (char *)bearer, profile,
                          (uint8_t *)method, len, (char *)tool, out);
}

static inline uint64_t mcp_submit_adapter(struct sp_managed_owner *owner,
        const struct sp_managed_token *slot, const struct sp_mcp_authz_ctx *ctx,
        const char *bearer, uint32_t profile, const uint8_t *method, uint32_t len,
        const char *tool)
{
    return goMCPSubmit(owner, (struct sp_managed_token *)slot,
                       (struct sp_mcp_authz_ctx *)ctx, (char *)bearer, profile,
                       (uint8_t *)method, len, (char *)tool);
}

static inline int32_t mcp_register_bridge(void)
{
    struct sp_mcp_callbacks_v1 table = {
        SP_MCP_AUTHZ_ABI_V1, sizeof(table),
        mcp_authorize_adapter, mcp_submit_adapter, goMCPCancel
    };
    if (llb_mcp_proxy_abi_v1() != SP_MCP_AUTHZ_ABI_V1)
        return SP_MCP_CALL_ABI;
    return llb_mcp_register_v1(&table);
}
*/
import "C"

import (
	"context"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"

	cmn "github.com/loxilb-io/loxilb/common"
	"github.com/loxilb-io/loxilb/pkg/jwtauth"
	"github.com/loxilb-io/loxilb/pkg/mcpauthz"
	tk "github.com/loxilb-io/loxilib"
)

type mcpAuthzEngine interface {
	Authorize(mcpauthz.Request) mcpauthz.Decision
	Submit(context.Context, mcpauthz.Request) <-chan mcpauthz.Decision
}

type mcpAuthzBridge struct {
	engine mcpAuthzEngine
	limit  int
	mu     sync.Mutex
	jobs   map[uint64]context.CancelFunc
}

var (
	activeMCPBridge atomic.Pointer[mcpAuthzBridge]
	mcpJobSerial    atomic.Uint64
	mcpRegisterOnce = sync.OnceValue(func() C.int32_t { return C.mcp_register_bridge() })
)

func mcpDPMode(protocol string, profile uint32) (C.uint8_t, bool) {
	switch protocol {
	case "":
		return C.SP_MCP_NONE, profile == 0
	case cmn.MCPStatelessProtocolVersion:
		return C.SP_MCP_STATELESS_2026, profile == 0
	case cmn.MCPManagedProtocolVersion:
		return C.SP_MCP_MANAGED_2025, profile != 0
	default:
		return C.SP_MCP_NONE, false
	}
}

func initMCPAuthzDP(verifier mcpauthz.Verifier) {
	if rc := mcpRegisterOnce(); rc != C.SP_MCP_CALL_OK {
		tk.LogIt(tk.LogError, "Managed MCP ABI registration refused (%d)\n", rc)
		return
	}
	bridge := &mcpAuthzBridge{
		engine: mcpauthz.New(verifier, time.Now, nil),
		limit:  int(C.proxy_num_workers()) * C.SP_MCP_SLOTS,
		jobs:   make(map[uint64]context.CancelFunc),
	}
	activeMCPBridge.CompareAndSwap(nil, bridge)
}

func mcpJobID() uint64 {
	for id := mcpJobSerial.Load(); id != math.MaxUint64; id = mcpJobSerial.Load() {
		if mcpJobSerial.CompareAndSwap(id, id+1) {
			return id + 1
		}
	}
	return 0
}

func (bridge *mcpAuthzBridge) reserve(id uint64) (context.Context, bool) {
	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.jobs) >= bridge.limit {
		return nil, false
	}
	ctx, cancel := context.WithCancel(context.Background())
	bridge.jobs[id] = cancel
	return ctx, true
}

func (bridge *mcpAuthzBridge) finish(id uint64) {
	bridge.mu.Lock()
	cancel := bridge.jobs[id]
	delete(bridge.jobs, id)
	bridge.mu.Unlock()
	cancel()
}

func mcpCString(ptr *C.char, capacity int) (string, bool) {
	if ptr == nil {
		return "", false
	}
	size := C.strnlen(ptr, C.size_t(capacity))
	if size == C.size_t(capacity) {
		return "", false
	}
	return C.GoStringN(ptr, C.int(size)), true
}

func decodeMCPAuthzInput(ctx *C.struct_sp_mcp_authz_ctx, bearer *C.char,
	profile C.uint32_t, method *C.uint8_t, length C.uint32_t, tool *C.char,
) (mcpauthz.Request, C.int32_t) {
	if ctx == nil || ctx.rule_id == 0 || profile == 0 || method == nil ||
		length == 0 || length > C.SP_MCP_METHOD_MAX {
		return mcpauthz.Request{}, C.SP_MCP_CALL_INVALID
	}
	if ctx.abi != C.SP_MCP_AUTHZ_ABI_V1 {
		return mcpauthz.Request{}, C.SP_MCP_CALL_ABI
	}
	rawBearer, bearerOK := mcpCString(bearer, jwtauth.MaxTokenBytes+1)
	toolName, toolOK := mcpCString(tool, 128)
	requestID, requestOK := mcpCString(&ctx.request_id[0], len(ctx.request_id))
	listener, listenerOK := mcpCString(&ctx.svc_ident[0], len(ctx.svc_ident))
	if !bearerOK || !toolOK || !requestOK || !listenerOK {
		return mcpauthz.Request{}, C.SP_MCP_CALL_INVALID
	}
	return mcpauthz.Request{
		ProfileID: uint32(profile),
		Bearer:    rawBearer,
		Method:    C.GoStringN((*C.char)(unsafe.Pointer(method)), C.int(length)),
		Tool:      toolName,
		RequestID: requestID,
		Listener:  listener,
		Rule:      strconv.FormatUint(uint64(ctx.rule_id), 10),
	}, C.SP_MCP_CALL_OK
}

func mcpTimeNS(expiry time.Time) (C.int64_t, bool) {
	if expiry.IsZero() {
		return 0, false
	}
	ns := expiry.UnixNano()
	return C.int64_t(ns), ns != 0 && time.Unix(0, ns).Equal(expiry)
}

func copyMCPResultText(dst []C.char, src string) {
	for i := 0; i < len(src) && i < len(dst)-1; i++ {
		dst[i] = C.char(src[i])
	}
}

// marshalMCPDecision is shared by immediate, ready-on-submit and queued results.
func marshalMCPDecision(out *C.struct_sp_mcp_authz_result, decision mcpauthz.Decision) {
	*out = C.struct_sp_mcp_authz_result{abi: C.SP_MCP_AUTHZ_ABI_V1}
	if decision.Code == mcpauthz.NeedAsync {
		out.kind = C.SP_MCP_NEED_ASYNC
		return
	}
	if decision.Code == mcpauthz.Allowed {
		clientExpiry, clientOK := mcpTimeNS(decision.TokenExpiry)
		var upstreamExpiry C.int64_t
		kind := C.uint8_t(C.SP_MCP_UP_NONE)
		backend := decision.Backend
		backendOK := backend.ExpiresAt.IsZero()
		if backend.Value != "" {
			kind = C.SP_MCP_UP_STATIC
			if !backend.ExpiresAt.IsZero() {
				kind = C.SP_MCP_UP_EXPIRING
				upstreamExpiry, backendOK = mcpTimeNS(backend.ExpiresAt)
			}
			backendOK = backendOK && cmn.ValidMCPBearer(backend.Value)
		}
		if clientOK && backendOK {
			out.kind, out.http_status, out.upstream_kind = C.SP_MCP_ALLOW, 200, kind
			out.token_exp_unix_ns, out.upstream_exp_unix_ns = clientExpiry, upstreamExpiry
			if backend.Value != "" {
				copyMCPResultText(out.upstream_authz[:], "Bearer "+backend.Value)
			}
			user := strings.Map(func(r rune) rune {
				if unicode.IsControl(r) {
					return -1
				}
				return r
			}, decision.Subject)
			if len(user) >= len(out.user) {
				user = user[:len(out.user)-1]
				for !utf8.ValidString(user) {
					user = user[:len(user)-1]
				}
			}
			copyMCPResultText(out.user[:], user)
			return
		}
		decision = mcpauthz.Decision{Code: mcpauthz.Unavailable}
	}
	out.kind = C.SP_MCP_DENY
	out.http_status = C.uint16_t(decision.Code.HTTPStatus())
	if out.http_status == 503 {
		out.retry_after = C.uint16_t(min(max(decision.RetryAfter, 0), math.MaxUint16))
	}
	copyMCPResultText(out.error_code[:], string(decision.Code))
}

//export goMCPAuthorize
func goMCPAuthorize(ctx *C.struct_sp_mcp_authz_ctx, bearer *C.char, profile C.uint32_t,
	method *C.uint8_t, length C.uint32_t, tool *C.char, out *C.struct_sp_mcp_authz_result,
) (rc C.int32_t) {
	if out == nil {
		return C.SP_MCP_CALL_INVALID
	}
	defer func() {
		if recover() != nil {
			marshalMCPDecision(out, mcpauthz.Decision{Code: mcpauthz.Unavailable})
			rc = C.SP_MCP_CALL_OK
		}
	}()
	request, rc := decodeMCPAuthzInput(ctx, bearer, profile, method, length, tool)
	if rc != C.SP_MCP_CALL_OK {
		return rc
	}
	decision := mcpauthz.Decision{Code: mcpauthz.Unavailable}
	if bridge := activeMCPBridge.Load(); bridge != nil {
		decision = bridge.engine.Authorize(request)
	}
	marshalMCPDecision(out, decision)
	return C.SP_MCP_CALL_OK
}

func publishMCPDecision(owner *C.struct_sp_managed_owner, slot C.struct_sp_managed_token,
	decision mcpauthz.Decision,
) {
	var result C.struct_sp_mcp_authz_result
	if decision.Code == mcpauthz.NeedAsync {
		decision.Code = mcpauthz.Unavailable
	}
	marshalMCPDecision(&result, decision)
	if rc := C.llb_mcp_publish_v1(owner, &slot, &result); rc < 0 {
		marshalMCPDecision(&result, mcpauthz.Decision{Code: mcpauthz.Unavailable})
		C.llb_mcp_publish_v1(owner, &slot, &result)
	}
}

//export goMCPSubmit
func goMCPSubmit(owner *C.struct_sp_managed_owner, slot *C.struct_sp_managed_token,
	ctx *C.struct_sp_mcp_authz_ctx, bearer *C.char, profile C.uint32_t,
	method *C.uint8_t, length C.uint32_t, tool *C.char,
) (job C.uint64_t) {
	if owner == nil || slot == nil {
		return 0
	}
	token := *slot
	bridge := activeMCPBridge.Load()
	var reserved bool
	defer func() {
		if recover() != nil && job != 0 {
			publishMCPDecision(owner, token, mcpauthz.Decision{Code: mcpauthz.Unavailable})
			if reserved {
				bridge.finish(uint64(job))
			}
		}
	}()
	request, rc := decodeMCPAuthzInput(ctx, bearer, profile, method, length, tool)
	if rc != C.SP_MCP_CALL_OK {
		return 0
	}
	id := mcpJobID()
	if id == 0 {
		return 0
	}
	job = C.uint64_t(id)
	if bridge == nil {
		publishMCPDecision(owner, token, mcpauthz.Decision{Code: mcpauthz.Unavailable})
		return job
	}
	goCtx, admitted := bridge.reserve(id)
	if !admitted {
		publishMCPDecision(owner, token, mcpauthz.Decision{Code: mcpauthz.Busy, RetryAfter: 1})
		return job
	}
	reserved = true
	done := bridge.engine.Submit(goCtx, request)
	if done == nil {
		publishMCPDecision(owner, token, mcpauthz.Decision{Code: mcpauthz.Unavailable})
		bridge.finish(id)
		return job
	}
	select {
	case decision, ok := <-done:
		if !ok {
			decision.Code = mcpauthz.Unavailable
		}
		publishMCPDecision(owner, token, decision)
		bridge.finish(id)
	default:
		go func() {
			defer bridge.finish(id)
			defer func() {
				if recover() != nil {
					publishMCPDecision(owner, token, mcpauthz.Decision{Code: mcpauthz.Unavailable})
				}
			}()
			decision, ok := <-done
			if !ok {
				decision.Code = mcpauthz.Unavailable
			}
			publishMCPDecision(owner, token, decision)
		}()
	}
	return job
}

//export goMCPCancel
func goMCPCancel(job C.uint64_t) {
	bridge := activeMCPBridge.Load()
	if bridge == nil || job == 0 {
		return
	}
	bridge.mu.Lock()
	cancel := bridge.jobs[uint64(job)]
	bridge.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}
