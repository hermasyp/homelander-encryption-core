package homelandercore

/*
#cgo CFLAGS: -I${SRCDIR}/include
#cgo LDFLAGS: ${SRCDIR}/lib/linux-x86_64/libhomelander_encryption_core_ffi_c.a -ldl -lm -lpthread
#include <stdlib.h>
#include "homelander_core.h"
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"unsafe"
)

type Response struct {
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error string          `json:"error"`
}

func Version() uint32 {
	return uint32(C.homelander_core_version())
}

func Call(request map[string]any, out any) error {
	raw, err := json.Marshal(request)
	if err != nil {
		return err
	}
	input := C.CString(string(raw))
	defer C.free(unsafe.Pointer(input))
	result := C.homelander_core_call(input)
	if result == nil {
		return fmt.Errorf("homelander core returned null")
	}
	defer C.homelander_core_free(result)
	var response Response
	if err := json.Unmarshal([]byte(C.GoString(result)), &response); err != nil {
		return err
	}
	if !response.OK {
		return fmt.Errorf("%s", response.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(response.Data, out)
}

func CallRaw(request map[string]any) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := Call(request, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}
