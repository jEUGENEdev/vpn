//go:build darwin

package owner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	xnet "github.com/xtls/xray-core/common/net"
	"io"
	"net/netip"
	"os"
	"os/exec"
)

func rawLookup(ctx context.Context, network string, source, dest netip.AddrPort) (process, error) {
	pid, name, path, err := xnet.FindProcess(network, source.Addr().String(), source.Port(), dest.Addr().String(), dest.Port())
	return process{pid, name, path}, err
}

func newProcessLookup() (processLookup, io.Closer, error) {
	if os.Geteuid() != 0 {
		return rawLookup, nil, nil
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, nil, err
	}
	return startHelper(exec.Command(exe, "--lookup-owner"))
}

func ServeHelper() error {
	if os.Geteuid() != 0 {
		return errors.New("owner helper needs service privileges")
	}
	for _, f := range []*os.File{os.Stdin, os.Stdout} {
		s, e := f.Stat()
		if e != nil || s.Mode()&os.ModeNamedPipe == 0 {
			return errors.New("owner helper requires inherited pipes")
		}
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 8192)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var q ownerQuery
		reply := ownerReply{}
		if json.Unmarshal(scanner.Bytes(), &q) != nil || !q.Source.IsValid() || !q.Destination.IsValid() || (q.Network != "tcp" && q.Network != "udp") {
			reply.Error = "invalid connection tuple"
		} else {
			p, e := rawLookup(context.Background(), q.Network, q.Source, q.Destination)
			if e != nil || !p.valid() {
				reply.Error = "owner unavailable"
			} else {
				reply.Process = p
			}
		}
		if e := encoder.Encode(reply); e != nil {
			return e
		}
	}
	return scanner.Err()
}
