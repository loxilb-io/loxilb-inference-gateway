/*
 * Copyright (c) 2022 NetLOX Inc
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
package handler

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"syscall"

	"github.com/go-openapi/runtime/middleware"
	"github.com/loxilb-io/loxilb/api/loxinlp"
	"github.com/loxilb-io/loxilb/api/models"
	"github.com/loxilb-io/loxilb/api/restapi/operations"
	cmn "github.com/loxilb-io/loxilb/common"
	tk "github.com/loxilb-io/loxilb/internal/tk"
)

// addrAddNoHook adds an address to an interface for the address handlers.
// A test replaces it.
var addrAddNoHook = loxinlp.AddIfaceAddr

// addressAddResponse answers an address add from its error: an address the
// interface already has is a success; a missing device is 404 with its
// reason; a refused input is 400; anything else is 500 with a log reference.
func addressAddResponse(err error) middleware.Responder {
	var invalid *cmn.ValidationError
	switch {
	case err == nil, errors.Is(err, syscall.EEXIST):
		return &ResultResponse{Result: "Success"}
	case errors.Is(err, syscall.ENODEV):
		return errorResponseWithCode(http.StatusNotFound, err.Error())
	case errors.As(err, &invalid):
		return &ErrorResponse{Payload: ResultErrorResponseError(err)}
	default:
		return &ErrorResponse{Payload: internalError(err.Error())}
	}
}

func ConfigPostIPv4Address(params operations.PostConfigIpv4addressParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: IPv4 address %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)
	return addressAddResponse(addrAddNoHook(*params.Attr.IPAddress, *params.Attr.Dev))
}

func ConfigDeleteIPv4Address(params operations.DeleteConfigIpv4addressIPAddressMaskDevIfNameParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: IPv4 address   %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)
	ipNet := fmt.Sprintf("%s/%s", params.IPAddress, params.Mask)
	ret := loxinlp.DelAddrNoHook(ipNet, params.IfName)
	if ret != 0 {
		return &ResultResponse{Result: "fail"}
	}
	return &ResultResponse{Result: "Success"}
}

func ConfigGetIPv4Address(params operations.GetConfigIpv4addressAllParams, principal interface{}) middleware.Responder {
	tk.LogIt(tk.LogTrace, "api: IPv4 address   %s API called. url : %s\n", params.HTTPRequest.Method, params.HTTPRequest.URL)
	res, _ := ApiHooks.NetAddrGet()
	var result []*models.IPV4AddressGetEntry
	result = make([]*models.IPV4AddressGetEntry, 0)
	for _, ipaddrs := range res {
		// NetAddrGet is family-agnostic - keep only IPv4 entries here
		v4 := make([]string, 0, len(ipaddrs.IP))
		for _, ip := range ipaddrs.IP {
			if !strings.Contains(ip, ":") {
				v4 = append(v4, ip)
			}
		}
		if len(v4) == 0 {
			continue
		}
		var tmpResult models.IPV4AddressGetEntry
		tmpResult.Dev = ipaddrs.Dev
		helperSync := int64(ipaddrs.Sync)
		tmpResult.Sync = &helperSync
		tmpResult.IPAddress = v4
		result = append(result, &tmpResult)
	}
	return operations.NewGetConfigIpv4addressAllOK().WithPayload(&operations.GetConfigIpv4addressAllOKBody{IPAttr: result})
}
