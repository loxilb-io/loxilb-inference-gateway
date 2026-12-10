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

package common

import "errors"

// The client CA of FrontendTLSEffectiveArg when it is not a certificate ID
// or a file path.
const (
	// FrontendTLSInlineCA: the CA bundle came inline (client_ca_cert_data).
	FrontendTLSInlineCA = "inline"
	// FrontendTLSNoCA: the listener verifies no client certificate.
	FrontendTLSNoCA = "none"
)

// The client certificate modes FrontendTLSEffectiveArg reports.
const (
	FrontendTLSModeDisabled = "disabled"
	FrontendTLSModeOptional = "optional"
	FrontendTLSModeRequired = "required"
)

// CapabilityFrontendClientCACertID names mtls_frontend.client_ca_cert_id on
// the capabilities surface.
const CapabilityFrontendClientCACertID = "frontend_client_ca_cert_id"

// ReasonFrontendTLSNotBuilt: the gateway was built without client-certificate
// support, so no rule can verify client certificates.
const ReasonFrontendTLSNotBuilt = "FRONTEND_TLS_NOT_BUILT"

// FrontendTLSEffectiveArg - what the data plane has installed for the client
// side of a rule's listener, beside what the rule asks for in mtls_frontend.
// Everything but Status describes the installed policy and never the request.
// It says which policy new client connections are verified under, not that
// any connection was. The states of Status are those of the backend leg
// (BackendTLSApplied and the others). A read model, never replayed into a
// POST.
type FrontendTLSEffectiveArg struct {
	// Status - applied, pending, failed or unsupported
	Status string `json:"status"`
	// ClientCertMode - disabled, optional or required
	ClientCertMode string `json:"client_cert_mode"`
	// ClientCA - the certificate ID of the CA bundle, "inline", the file
	// path, or "none"
	ClientCA string `json:"client_ca"`
	// RequireClientCN - the client certificate's name is checked
	RequireClientCN bool `json:"require_client_cn"`
	// ClientCNPattern - the name pattern checked, when RequireClientCN
	ClientCNPattern string `json:"client_cn_pattern,omitempty"`
	// Generation - how many times the listener's frontend context was
	// replaced in place since the listener was created
	Generation uint32 `json:"generation"`
}

// FrontendTLSBuildPrecondition is the one answer to whether this gateway can
// verify client certificates. The capabilities surface asks it; rule
// admission refuses mtls_frontend in such a build (common_mtls_disabled.go).
// build is MTLSBuild; it is an argument so that both answers can be tested in
// one build.
func FrontendTLSBuildPrecondition(build bool) *ServerPreconditionError {
	if build {
		return nil
	}
	return &ServerPreconditionError{
		Reason: ReasonFrontendTLSNotBuilt,
		Err: errors.New("client certificate verification needs a gateway built with client-certificate " +
			"support; this one was built without it, and no request can change that"),
	}
}

// FrontendClientCACertIDOf returns the certificate ID a rule verifies client
// certificates against, or "" when the rule verifies none or names its CA
// another way.
func FrontendClientCACertIDOf(f *MTLSFrontendConfig) string {
	if f == nil || f.ClientCertMode == "" || f.ClientCertMode == FrontendTLSModeDisabled {
		return ""
	}
	return f.ClientCACertID
}
