package emulator

import (
	"strconv"
	"strings"
	"sync"
)

// launchServiceReader looks up named launchd TCP ports in the release. The
// data volume template supplies /etc/services on split-volume systems.
func launchServiceReader(readFile func(string) ([]byte, bool, error)) func(string) (uint16, bool, error) {
	load := sync.OnceValues(func() (map[string]uint16, error) {
		for _, path := range []string{"/System/Library/Templates/Data/private/etc/services", "/private/etc/services"} {
			data, ok, err := readFile(path)
			if err != nil {
				return nil, err
			}
			if ok {
				return tcpServicePorts(data), nil
			}
		}
		return nil, nil
	})
	return func(name string) (uint16, bool, error) {
		ports, err := load()
		port, ok := ports[name]
		return port, ok, err
	}
}

func tcpServicePorts(data []byte) map[string]uint16 {
	ports := make(map[string]uint16)
	for line := range strings.SplitSeq(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		number, proto, _ := strings.Cut(fields[1], "/")
		if proto != "tcp" {
			continue
		}
		port, err := strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		// Match the first TCP entry for either the primary name or an alias.
		for i, name := range fields {
			if _, exists := ports[name]; i != 1 && !exists {
				ports[name] = uint16(port)
			}
		}
	}
	return ports
}
