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

package snapshot

import (
	"fmt"
	"strings"

	cmn "github.com/loxilb-io/loxilb/common"
)

// dropRetiredLbFields brings the loadbalancer rules of a document written by
// an earlier release to what this release carries: the retired mtls_backend
// keys are discarded and a verify_server_cert request is reset to false. It
// returns one warning per change; a warning names the rule and the keys,
// never a value. None of this reached the data plane, so the rule behaves as
// it did before.
func dropRetiredLbFields(doc *Document) []string {
	var warns []string
	for i := range doc.Domains.LoadBalancer {
		serv := &doc.Domains.LoadBalancer[i].Serv
		rule := fmt.Sprintf("loadbalancer %s:%d/%s", serv.ServIP, serv.ServPort, serv.Proto)
		if names := serv.MTLSBackend.DropRetired(); len(names) > 0 {
			warns = append(warns, rule+": mtls_backend keys no longer supported and ignored: "+strings.Join(names, ", "))
		}
		if serv.MTLSBackend.ResetUnverifiable(serv.BackendCaCertId) {
			warns = append(warns, rule+": mtls_backend.verify_server_cert names no backend_ca_cert_id and was reset to false; it had no effect")
		}
	}
	return warns
}

// convertUnsupportedMirrors brings the mirrors of a document written by an
// earlier release to what this release adds. An RSPAN copied packets exactly
// as a SPAN does and becomes one. An ERSPAN and a mirror attached to a rule
// never copied a packet, and the copies of a SPAN with a VLAN had another tag
// than the one asked for; these are left out. It returns one warning per
// change, which names the mirror.
func convertUnsupportedMirrors(doc *Document) []string {
	var warns []string
	var kept []cmn.MirrGetMod
	for _, m := range doc.Domains.Mirror {
		mirror := fmt.Sprintf("mirror %q: ", m.Ident)
		switch {
		case m.Target.AttachMent == cmn.MirrAttachRule:
			warns = append(warns, mirror+"attachment to a rule is not supported; the mirror was left out")
			continue
		case m.Info.MirrType == cmn.MirrTypeErspan:
			warns = append(warns, mirror+"ERSPAN is not supported; the mirror was left out")
			continue
		case m.Info.MirrVlan != 0:
			warns = append(warns, mirror+"a tagged mirror copy is not supported; the mirror was left out")
			continue
		case m.Info.MirrType == cmn.MirrTypeRspan:
			m.Info.MirrType = cmn.MirrTypeSpan
			warns = append(warns, mirror+"RSPAN is not supported; the mirror was restored as SPAN, which copies the same packets")
		}
		kept = append(kept, m)
	}
	doc.Domains.Mirror = kept
	return warns
}
