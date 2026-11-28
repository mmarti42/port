//go:build !linux || !cgo || !mitgss

package kerberos

import "errors"

type Acceptor struct{}

var errNoGSS = errors.New("inbound Kerberos requires the Linux ranger-pdp build with -tags mitgss (Compose pdp image)")

func NewAcceptor(principal, keytab string) (*Acceptor, error) { return nil, errNoGSS }
func (*Acceptor) Accept([]byte) (string, []byte, error)       { return "", nil, errNoGSS }
func (*Acceptor) Close()                                      {}
func DefaultRealm() string                                    { return "" }
