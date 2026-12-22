package releases

import "testing"

func TestCheckDevice(t *testing.T) {
	for device, ok := range map[string]bool{
		"iPhone8,1": true, "iPhone10,3": true, "iPhone11,2": true, "iPhone17,1": true,
		"iPad5,1": true, "iPad7,5": true, "iPad8,1": true, "iPad13,4": true, "iPod9,1": true, "Macmini9,1": true,
		"AppleTV5,3": true, "AppleTV14,1": true, "AudioAccessory5,1": true,
		"RealityDevice14,1": true, "RealityDevice17,1": true, "Watch7,1": true,
		"iPhone7,2": false, "iPad4,1": false, "iPod7,1": false, "AppleTV3,2": false, "Watch4,1": false, "Watch6,1": false,
	} {
		if err := CheckDevice(device); (err == nil) != ok {
			t.Errorf("CheckDevice(%s) = %v", device, err)
		}
	}
}
