package emulator

import (
	"strconv"
	"strings"
	"sync"
)

// launchServiceReader looks up named launchd TCP and UDP ports in the release. The
// data volume template supplies /etc/services on split-volume systems.
func launchServiceReader(readFile func(string) ([]byte, bool, error)) func(string, string) (uint16, bool, error) {
	load := sync.OnceValues(func() (map[serviceKey]uint16, error) {
		for _, path := range []string{"/System/Library/Templates/Data/private/etc/services", "/private/etc/services"} {
			data, ok, err := readFile(path)
			if err != nil {
				return nil, err
			}
			if ok {
				return launchServicePorts(data), nil
			}
		}
		return nil, nil
	})
	return func(name, protocol string) (uint16, bool, error) {
		ports, err := load()
		port, ok := ports[serviceKey{name, protocol}]
		return port, ok, err
	}
}

type serviceKey struct{ name, protocol string }

func launchServicePorts(data []byte) map[serviceKey]uint16 {
	ports := make(map[serviceKey]uint16)
	for line := range strings.SplitSeq(string(data), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		number, protocol, _ := strings.Cut(fields[1], "/")
		if protocol != "tcp" && protocol != "udp" {
			continue
		}
		port, err := strconv.ParseUint(number, 10, 16)
		if err != nil || port == 0 {
			continue
		}
		// Match the first entry of each protocol for either the primary name or an alias.
		for i, name := range fields {
			key := serviceKey{name, protocol}
			if _, exists := ports[key]; i != 1 && !exists {
				ports[key] = uint16(port)
			}
		}
	}
	return ports
}
