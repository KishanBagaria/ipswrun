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
	case watchOS:
		return dyldcache.WatchOS
	case visionOS:
		return dyldcache.VisionOS
	}
	return dyldcache.MacOS
}

// checkDevice refuses devices whose OS has no supported shared cache before anything is looked up:
// iPhones/iPads that stopped before iOS 14 (pre-A9 iPhones, pre-A8 iPads), 32-bit Apple TVs before
// AppleTV5,3, and Apple Watches before Watch7,1 (armv7k or arm64_32).
func checkDevice(device string) error {
	product, _, _ := strings.Cut(device, ",")
	switch {
	case strings.HasPrefix(product, "iPhone"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "iPhone")); err == nil && major < 8 {
			return fmt.Errorf("--device %s stopped before iOS 14; pass an iPhone from iPhone8,1 on, or an iPad from iPad5,1 on", device)
		}
	case strings.HasPrefix(product, "iPad"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "iPad")); err == nil && major < 5 {
			return fmt.Errorf("--device %s stopped before iOS 14; pass an iPhone from iPhone8,1 on, or an iPad from iPad5,1 on", device)
		}
	case strings.HasPrefix(product, "iPod"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "iPod")); err == nil && major < 9 {
			return fmt.Errorf("--device %s stopped before iOS 14; pass iPod9,1", device)
		}
	case strings.HasPrefix(product, "AppleTV"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "AppleTV")); err == nil && major < 5 {
			return fmt.Errorf("--device %s has a 32-bit chip with no arm64 code; pass AppleTV5,3 or later", device)
		}
	case strings.HasPrefix(product, "Watch"):
		if major, err := strconv.Atoi(strings.TrimPrefix(product, "Watch")); err == nil && major < 7 {
			return fmt.Errorf("--device %s uses armv7k or arm64_32, not 64-bit arm64; pass Watch7,1 or later (watchOS 26+)", device)
		}
	}
	return nil
}
