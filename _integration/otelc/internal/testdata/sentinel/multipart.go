// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2026-present Datadog, Inc.

package sentinel

import (
	"fmt"
	"net/http"
	"unsafe"

	"github.com/DataDog/dd-iast-go/internal/model/constants"
)

// multipartFormFields reads a field of a multipart form: its value has the multipart origin and the name of
// the field.
func multipartFormFields() error {
	const value = "sentinel-form-value"
	request := sentinelRequest{
		method: http.MethodPost, target: "/", contentType: "multipart/form-data; boundary=sentinel",
		body: "--sentinel\r\nContent-Disposition: form-data; name=\"field\"\r\n\r\n" + value + "\r\n--sentinel--\r\n",
	}
	return request.serve(func(r *http.Request) error {
		field := r.FormValue("field")
		if field != value {
			return fmt.Errorf("the field is %q", field)
		}
		return labelled(r, unsafe.Pointer(unsafe.StringData(field)), len(field), constants.OriginHttpRequestMultipartParameter, "field") //nolint:gosec // The field stays live through the call.
	})
}
