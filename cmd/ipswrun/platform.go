package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/KishanBagaria/ipswrun/dyldcache"
)

// platformOf is the platform of the system an OS of osOf's runs.
func platformOf(system string) dyldcache.Platform {
	switch system {
	case iOS:
		return dyldcache.IOS
	case tvOS:
		return dyldcache.TVOS
	}
	return dyldcache.MacOS
}

// checkDevice refuses an iPhone or iPad --device with a chip before the A12 (whose iOS has no
// arm64e shared cache), and a 32-bit Apple TV before AppleTV5,3, before anything is looked up.
func checkDevice(device string) error {
	product, _, _ := strings.Cut(device, ",")
	switch {
	case strings.HasPrefix(product, "iPhone"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "iPhone")); err == nil && major < 11 {
			return fmt.Errorf("--device %s has a chip before the A12, whose iOS has no arm64e shared cache; pass an iPhone from iPhone11,2 on, or an iPad from iPad8,1 on", device)
		}
	case strings.HasPrefix(product, "iPad"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "iPad")); err == nil && major < 8 {
			return fmt.Errorf("--device %s has a chip before the A12, whose iOS has no arm64e shared cache; pass an iPhone from iPhone11,2 on, or an iPad from iPad8,1 on", device)
		}
	case strings.HasPrefix(product, "AppleTV"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "AppleTV")); err == nil && major < 5 {
			return fmt.Errorf("--device %s has a 32-bit chip with no arm64 code; pass AppleTV5,3 or later", device)
		}
	}
	return nil
}
