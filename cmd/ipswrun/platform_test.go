package main

import "testing"

func TestCheckDevice(t *testing.T) {
	for device, ok := range map[string]bool{
		"iPhone11,2": true, "iPhone17,1": true, "iPad8,1": true, "iPad13,4": true, "Macmini9,1": true,
		"AppleTV5,3": true, "AppleTV14,1": true, "RealityDevice14,1": true, "RealityDevice17,1": true, "Watch7,1": true,
		"iPhone10,3": false, "iPad7,5": false, "AppleTV3,2": false, "Watch4,1": false, "Watch6,1": false,
	} {
		if err := checkDevice(device); (err == nil) != ok {
			t.Errorf("checkDevice(%s) = %v", device, err)
		}
	}
}
