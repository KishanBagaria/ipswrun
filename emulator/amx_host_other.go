//go:build !(darwin && arm64)

package emulator

func emulateAMXComputeHost(_ *amxState, _ uint32, _ uint64, _ int) bool {
	return false
}
