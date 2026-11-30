package main

/*
#define GP_PDP_CGO
#include "../native/gp_pdp_go.h"
#include <string.h>
*/
import "C"

import (
	"errors"
	"runtime"
	"unsafe"
)

var worker bridge

func option(s *C.char) (string, error) {
	if s == nil {
		return "", nil
	}
	const limit = 4096
	n := C.strnlen(s, limit)
	if n == limit {
		return "", errors.New("configuration string exceeds 4095 bytes")
	}
	return C.GoStringN(s, C.int(n)), nil
}

func putText(dst *C.char, capacity C.size_t, text string) {
	if dst == nil || capacity == 0 {
		return
	}
	length := int(min(C.size_t(len(text)), capacity-1))
	buf := unsafe.Slice((*byte)(unsafe.Pointer(dst)), length+1)
	copy(buf, text)
	buf[length] = 0
}

//export gp_pdp_open_v1
func gp_pdp_open_v1(service, policies, roles, tags, userstore, diagnostic *C.char, capacity C.size_t) C.int {
	return C.int(worker.call(func() error {
		putText(diagnostic, capacity, "")
		if worker.server != nil {
			return errors.New("PDP is already open")
		}
		var config Config
		for _, field := range []struct {
			input *C.char
			dest  *string
		}{{service, &config.Service}, {policies, &config.Policies}, {roles, &config.Roles}, {tags, &config.Tags}, {userstore, &config.UserStore}} {
			value, err := option(field.input)
			if err != nil {
				return err
			}
			*field.dest = value
		}
		if config.Service == "" || config.Policies == "" {
			return errors.New("service and policies are required")
		}
		runtime.GOMAXPROCS(1)
		server, err := New(config)
		if err == nil {
			worker.server = server
		}
		return err
	}, func(err error) { putText(diagnostic, capacity, err.Error()) }))
}

//export gp_pdp_reload_v1
func gp_pdp_reload_v1(diagnostic *C.char, capacity C.size_t) C.int {
	return C.int(worker.call(func() error {
		putText(diagnostic, capacity, "")
		if worker.server == nil {
			return errors.New("PDP is not open")
		}
		return worker.server.Reload()
	}, func(err error) { putText(diagnostic, capacity, err.Error()) }))
}

//export gp_pdp_evaluate_v1
func gp_pdp_evaluate_v1(data *C.char, size C.size_t, peer C.int32_t, result *C.gp_pdp_result_v1) C.int {
	return C.int(worker.call(func() error {
		if result == nil || data == nil || size == 0 || size > C.GP_PDP_MAX_REQUEST {
			return errors.New("invalid evaluate arguments")
		}
		if worker.server == nil {
			return errors.New("PDP is not open")
		}
		response, err := worker.server.evaluateJSON(C.GoBytes(unsafe.Pointer(data), C.int(size)), int32(peer))
		if err != nil {
			return err
		}
		result.policy_id = C.int64_t(response.PolicyID)
		result.policy_version = C.int64_t(response.PolicyVersion)
		putText(&result.text[0], C.GP_PDP_MAX_TEXT+1, response.Text)
		result.text_len = C.uint32_t(len(response.Text))
		result.decision = C.uint32_t(response.Decision)
		return nil
	}, func(err error) {
		if result != nil {
			result.decision = C.GP_PDP_ERROR
			result.policy_id = -1
			result.policy_version = -1
			putText(&result.text[0], C.GP_PDP_MAX_TEXT+1, err.Error())
			result.text_len = C.uint32_t(min(len(err.Error()), int(C.GP_PDP_MAX_TEXT)))
		}
	}))
}
