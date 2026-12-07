//go:build mcp_authz_test

package loxinet

/*
#include <stdlib.h>
#include "uthash.h"
#include "sockproxy.h"
#include "sockproxy_pool.h"
#include "sockproxy_mcp_mailbox.h"
#include "sockproxy_mcp_legacy.h"

enum {
    c_result_size = sizeof(struct sp_mcp_authz_result),
    c_result_align = _Alignof(struct sp_mcp_authz_result),
    c_slot_size = sizeof(struct sp_mcp_slot),
    c_slot_align = _Alignof(struct sp_mcp_slot),
    c_client_offset = offsetof(struct sp_mcp_authz_result, token_exp_unix_ns),
    c_upstream_offset = offsetof(struct sp_mcp_authz_result, upstream_exp_unix_ns)
};

static inline struct sp_managed_owner *test_mcp_owner(void)
{
    struct sp_managed_owner *owner = calloc(1, sizeof(*owner));
    if (owner)
        owner->wake_fd = -1;
    return owner;
}

static inline unsigned test_mcp_occupied(const struct sp_managed_owner *owner)
{
    unsigned count = 0;
    for (unsigned i = 0; i < SP_MCP_SLOTS; i++)
        count += (atomic_load(&owner->slots[i].tag) & 7u) != 0;
    return count;
}

static inline struct proxy_map_ent *test_mcp_listener(void)
{
    return calloc(1, sizeof(struct proxy_map_ent));
}

static inline int test_mcp_add_pool(struct proxy_map_ent *listener, const char *key,
                                    uint32_t rule, uint32_t profile)
{
    struct proxy_epval *pool = sp_pool_alloc();
    if (!pool)
        return 0;
    strcpy(pool->ephash_key, key);
    pool->_id = rule;
    sp_pool_mcp_publish(pool, profile);
    if (!sp_pool_link(listener, pool))
        return 1;
    sp_pool_discard(pool);
    return 0;
}

static inline int test_mcp_repoint(struct proxy_map_ent *listener, const char *key,
                                   uint32_t profile, int valid)
{
    const struct sp_mcp_install_v1 install = {
        .abi = valid ? 1 : 2, .mode = SP_MCP_MANAGED_2025, .mcp_authz_id = profile,
    };
    struct proxy_epval *pool = sp_pool_index_find(sp_pool_index(listener), key);
    if (!pool || sp_mcp_install_check(&install, pool->_id))
        return 0;
    sp_pool_mcp_publish(pool, profile);
    return 1;
}

static inline void test_mcp_poison_live_rule(struct proxy_map_ent *listener, const char *key)
{
    struct proxy_epval *pool = sp_pool_index_find(sp_pool_index(listener), key);
    if (pool)
        pool->_id = UINT32_MAX;
}

static inline void test_mcp_free_listener(struct proxy_map_ent *listener)
{
    const sp_pool_index_t *index;
    while ((index = sp_pool_index(listener)) && index->first) {
        if (sp_pool_unlink(listener, index->first))
            abort();
    }
    while (sp_qsbr_pending())
        sp_qsbr_run_ready();
    free(listener);
}
*/
import "C"

import (
	"unsafe"
)

type testMCPOwner = C.struct_sp_managed_owner
type testMCPSlot = C.struct_sp_managed_token
type testMCPCredit = C.enum_sp_mcp_body_credit
type testMCPResult = C.struct_sp_mcp_authz_result
type testMCPListener = C.struct_proxy_map_ent

const (
	testMCPAllow = C.SP_MCP_ALLOW
	testMCPDeny  = C.SP_MCP_DENY
	testMCPAsync = C.SP_MCP_NEED_ASYNC
)

func testMCPLayout() ([6]uintptr, [6]uintptr) {
	var result testMCPResult
	var slot C.struct_sp_mcp_slot
	c := [6]uintptr{C.c_result_size, C.c_result_align, C.c_slot_size,
		C.c_slot_align, C.c_client_offset, C.c_upstream_offset}
	goLayout := [6]uintptr{unsafe.Sizeof(result), unsafe.Alignof(result),
		unsafe.Sizeof(slot), unsafe.Alignof(slot), unsafe.Offsetof(result.token_exp_unix_ns),
		unsafe.Offsetof(result.upstream_exp_unix_ns)}
	return c, goLayout
}

func testMCPCreateOwner() *testMCPOwner    { return C.test_mcp_owner() }
func testMCPFreeOwner(owner *testMCPOwner) { C.free(unsafe.Pointer(owner)) }
func testMCPOccupied(owner *testMCPOwner) int {
	return int(C.test_mcp_occupied(owner))
}
func testMCPAcquire(owner *testMCPOwner, credit *testMCPCredit) bool {
	return C.sp_mcp_body_acquire(owner, credit) != 0
}
func testMCPRelease(owner *testMCPOwner, credit *testMCPCredit) {
	C.sp_mcp_body_release(owner, credit)
}
func testMCPPark(owner *testMCPOwner, credit *testMCPCredit, slot *testMCPSlot) bool {
	return C.sp_mcp_park(owner, credit, slot) != 0
}
func testMCPTake(owner *testMCPOwner, slot *testMCPSlot, result *testMCPResult) bool {
	return C.sp_mcp_take(owner, slot, result) != 0
}
func testMCPDetach(owner *testMCPOwner, slot *testMCPSlot) { C.sp_mcp_detach(owner, slot) }
func testMCPError(result *testMCPResult) string            { return C.GoString(&result.error_code[0]) }

func testMCPCreateListener() *testMCPListener { return C.test_mcp_listener() }
func testMCPFreeListener(listener *testMCPListener) {
	C.test_mcp_free_listener(listener)
}
func testMCPAddPool(listener *testMCPListener, key string, rule, profile uint32) bool {
	cKey := C.CString(key)
	defer C.free(unsafe.Pointer(cKey))
	return C.test_mcp_add_pool(listener, cKey, C.uint32_t(rule), C.uint32_t(profile)) != 0
}
func testMCPRepoint(listener *testMCPListener, key string, profile uint32, valid int) bool {
	cKey := C.CString(key)
	defer C.free(unsafe.Pointer(cKey))
	return C.test_mcp_repoint(listener, cKey, C.uint32_t(profile), C.int(valid)) != 0
}
func testMCPPoisonLiveRule(listener *testMCPListener, key string) {
	cKey := C.CString(key)
	defer C.free(unsafe.Pointer(cKey))
	C.test_mcp_poison_live_rule(listener, cKey)
}
func testMCPSelect(listener *testMCPListener, host, path string) (rule, profile uint32) {
	cHost, cPath := C.CString(host), C.CString(path)
	defer C.free(unsafe.Pointer(cHost))
	defer C.free(unsafe.Pointer(cPath))
	var binding C.struct_sp_mcp_rule_binding
	if pool := C.sp_pool_mcp_select(listener, cHost, cPath, &binding); pool != nil {
		C.sp_pool_put(pool)
	}
	return uint32(binding.rule_id), uint32(binding.profile_id)
}

// testMCPCall creates bounded C inputs, then poisons and frees the decoded
// method after the actual C export returns.
func testMCPCall(owner *testMCPOwner, slot *testMCPSlot, profile, rule uint32,
	bearer, method, tool string,
) (testMCPResult, uint64, int) {
	ctx := C.struct_sp_mcp_authz_ctx{abi: 1, rule_id: C.uint32_t(rule)}
	token := C.CString(bearer)
	name := C.CString(tool)
	methodBytes := (*C.uint8_t)(C.CBytes([]byte(method)))
	defer C.free(unsafe.Pointer(token))
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(methodBytes))
	var result testMCPResult
	var job C.uint64_t
	var rc C.int32_t
	if slot == nil {
		rc = C.llb_mcp_authorize(&ctx, token, C.uint32_t(profile), methodBytes,
			C.uint32_t(len(method)), name, &result)
	} else {
		job = C.llb_mcp_authz_submit(owner, slot, &ctx, token, C.uint32_t(profile),
			methodBytes, C.uint32_t(len(method)), name)
		C.sp_mcp_set_job(owner, slot, job)
	}
	C.memset(unsafe.Pointer(methodBytes), 'x', C.size_t(len(method)))
	ctx.rule_id = 0
	return result, uint64(job), int(rc)
}

func testMCPDecode(body string) string {
	raw := C.CString(body)
	defer C.free(unsafe.Pointer(raw))
	method := (*C.char)(C.malloc(C.size_t(len(body))))
	defer C.free(unsafe.Pointer(method))
	headers := C.struct_sp_mcp_legacy_headers{}
	headers.version.data = C.CString("2025-11-25")
	headers.version.len = 10
	defer C.free(unsafe.Pointer(headers.version.data))
	post := C.CString("POST")
	defer C.free(unsafe.Pointer(post))
	var request C.struct_sp_mcp_legacy_request
	if C.sp_mcp_legacy_validate(&headers, post, raw, C.size_t(len(body)), method,
		C.size_t(len(body)), &request) != 0 {
		return ""
	}
	return C.GoStringN(request.method.data, C.int(request.method.len))
}
