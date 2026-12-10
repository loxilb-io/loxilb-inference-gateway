/*
 * Copyright (c) 2026 NetLOX Inc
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
 */

package loxinet

/*
#include <stdint.h>
// The service key as the health updates declare it in dpebpf_linux.go: one
// cgo package shares one definition.
struct proxy_ent {
  uint32_t xip;
  uint16_t xport;
  uint8_t inv;
  uint8_t protocol;
};
// The report of loxilb-ebpf/common/sockproxy.h, which this preamble cannot
// include. The two declarations must stay member for member the same.
struct proxy_fetls_state {
  uint8_t have_ssl;
  uint8_t mode;
  uint8_t require_cn;
  uint8_t crl_loaded;
  uint32_t generation;
  char cn_pattern[256];
  char ca_path[256];
};
int proxy_get_frontend_tls_state(struct proxy_ent *key, struct proxy_fetls_state *out);
*/
import "C"

import (
	"net"

	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// DpFrontendTLSStateGet - the client certificate policy the listener of a
// service has installed. ok is false when the service has no listener in the
// data plane (a rule that has not been pushed, or an IPv6 service).
func (e *DpEbpfH) DpFrontendTLSStateGet(svcIP net.IP, svcPort uint16, proto uint8) (frontendTLSInstalled, bool) {
	var key C.struct_proxy_ent
	var st C.struct_proxy_fetls_state

	if svcIP.To4() == nil {
		return frontendTLSInstalled{}, false
	}
	key.xip = C.uint(tk.IPtonl(svcIP))
	key.xport = C.ushort(tk.Htons(svcPort))
	key.protocol = C.uchar(proto)
	if C.proxy_get_frontend_tls_state(&key, &st) != 0 {
		return frontendTLSInstalled{}, false
	}
	return frontendTLSInstalled{
		tls:        st.have_ssl != 0,
		mode:       uint8(st.mode),
		requireCN:  st.require_cn != 0,
		cnPattern:  C.GoString(&st.cn_pattern[0]),
		caPath:     C.GoString(&st.ca_path[0]),
		generation: uint32(st.generation),
	}, true
}
