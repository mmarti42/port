//go:build linux && cgo && mitgss

// Package kerberos verifies HTTP Negotiate tokens using a service-specific
// MIT GSSAPI acceptor credential. Each HTTP request owns its GSS context.
package kerberos

/*
#cgo pkg-config: krb5-gssapi krb5
#include <stdlib.h>
#include <string.h>
#include <gssapi/gssapi.h>
#include <gssapi/gssapi_ext.h>
#include <gssapi/gssapi_krb5.h>
#include <krb5.h>

static OM_uint32 acquire(const char *principal, const char *keytab, gss_cred_id_t *out, OM_uint32 *minor) {
	gss_name_t name = GSS_C_NO_NAME;
	gss_buffer_desc input = {strlen(principal), (void *)principal};
	OM_uint32 status = gss_import_name(minor, &input, GSS_KRB5_NT_PRINCIPAL_NAME, &name);
	if (GSS_ERROR(status)) return status;
	gss_key_value_element_desc element = {"keytab",keytab};
	gss_key_value_set_desc store = {1,&element};
	status = gss_acquire_cred_from(minor, name, GSS_C_INDEFINITE, GSS_C_NO_OID_SET,
		GSS_C_ACCEPT, &store, out, NULL, NULL);
	OM_uint32 cleanup;
	gss_release_name(&cleanup,&name);
	return status;
}

static OM_uint32 accept_token(gss_cred_id_t cred, void *bytes, size_t length,
	gss_buffer_t user, gss_buffer_t response, OM_uint32 *minor) {
	gss_ctx_id_t ctx = GSS_C_NO_CONTEXT;
	gss_name_t name = GSS_C_NO_NAME;
	gss_buffer_desc token = {length,bytes};
	OM_uint32 status = gss_accept_sec_context(minor, &ctx, cred, &token, GSS_C_NO_CHANNEL_BINDINGS,
		&name, NULL, response, NULL, NULL, NULL);
	if (status == GSS_S_COMPLETE) status = gss_display_name(minor,name,user,NULL);
	OM_uint32 cleanup;
	if (ctx != GSS_C_NO_CONTEXT) gss_delete_sec_context(&cleanup,&ctx,GSS_C_NO_BUFFER);
	if (name != GSS_C_NO_NAME) gss_release_name(&cleanup,&name);
	return status;
}
*/
import "C"

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

type Acceptor struct {
	mu   sync.RWMutex
	cred C.gss_cred_id_t
}

// DefaultRealm uses the same system configuration as the MIT acceptor.
// Hadoop KerberosName uses the empty string if no default realm is available.
func DefaultRealm() string {
	var ctx C.krb5_context
	if C.krb5_init_context(&ctx) != 0 {
		return ""
	}
	defer C.krb5_free_context(ctx)
	var realm *C.char
	if C.krb5_get_default_realm(ctx, &realm) != 0 {
		return ""
	}
	defer C.krb5_free_default_realm(ctx, realm)
	return C.GoString(realm)
}

func NewAcceptor(principal, keytab string) (*Acceptor, error) {
	if principal == "" || keytab == "" || strings.ContainsRune(principal, 0) || strings.ContainsRune(keytab, 0) {
		return nil, errors.New("Kerberos requires a service principal and keytab")
	}
	name, path := C.CString(principal), C.CString(keytab)
	defer C.free(unsafe.Pointer(name))
	defer C.free(unsafe.Pointer(path))
	a := new(Acceptor)
	var minor C.OM_uint32
	if major := C.acquire(name, path, &a.cred, &minor); major != 0 {
		return nil, fmt.Errorf("acquire Kerberos acceptor %s: GSS status %d/%d", principal, major, minor)
	}
	return a, nil
}

func (a *Acceptor) Accept(token []byte) (string, []byte, error) {
	if len(token) == 0 {
		return "", nil, errors.New("empty SPNEGO token")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.cred == nil {
		return "", nil, errors.New("Kerberos acceptor is closed")
	}
	var name, response C.gss_buffer_desc
	var minor, cleanup C.OM_uint32
	major := C.accept_token(a.cred, unsafe.Pointer(&token[0]), C.size_t(len(token)), &name, &response, &minor)
	defer C.gss_release_buffer(&cleanup, &name)
	defer C.gss_release_buffer(&cleanup, &response)
	out := C.GoBytes(response.value, C.int(response.length))
	if major != 0 {
		return "", out, fmt.Errorf("Kerberos authentication GSS status %d/%d", major, minor)
	}
	return C.GoStringN((*C.char)(name.value), C.int(name.length)), out, nil
}

func (a *Acceptor) Close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cred != nil {
		var minor C.OM_uint32
		C.gss_release_cred(&minor, &a.cred)
	}
}
