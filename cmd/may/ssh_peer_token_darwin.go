//go:build darwin

package main

/*
#cgo LDFLAGS: -lbsm
#include <bsm/libbsm.h>
#include <sys/socket.h>
#include <sys/un.h>

static int read_peer_token(int fd, pid_t expected, audit_token_t *token) {
    socklen_t size = sizeof(*token);
    return getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, token, &size) == 0 &&
        size == sizeof(*token) && audit_token_to_pid(*token) == expected;
}
*/
import "C"
import (
	"net"
	"unsafe"
)

// Read from the accepted Agent socket, never from the SSH protocol payload.
func localSSHPeerToken(conn net.Conn, pid int) []byte {
	u, ok := conn.(*net.UnixConn)
	if !ok || pid <= 1 {
		return nil
	}
	raw, err := u.SyscallConn()
	if err != nil {
		return nil
	}
	var token C.audit_token_t
	var valid bool
	err = raw.Control(func(fd uintptr) { valid = C.read_peer_token(C.int(fd), C.pid_t(pid), &token) != 0 })
	if err != nil || !valid {
		return nil
	}
	return C.GoBytes(unsafe.Pointer(&token), C.int(C.sizeof_audit_token_t))
}
