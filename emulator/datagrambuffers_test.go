package emulator

import "testing"

func TestDatagramRoomFromGetters(t *testing.T) {
	getters := func(bti bool, values ...uint32) []byte {
		var code []byte
		for _, v := range values {
			if bti {
				code = le.AppendUint32(code, 0xd503245f)
			}
			code = append(code, le32(0x52800000|v<<5, 0xd65f03c0)...)
		}
		return code
	}
	mac := getters(false, 288, 288, 576, 4)
	phone := getters(true, 288, 288, 576, 4)
	for _, code := range [][]byte{mac, phone, getters(false, 288, 288, 576, 512, 4)} {
		if room, err := datagramRoomFromGetters(code); err != nil || le.Uint32(room) != 288 {
			t.Fatalf("mbuf getters: %x, %v", room, err)
		}
	}
	for _, code := range [][]byte{
		mac[:len(mac)-1],
		getters(false, 224, 80, 304, 4),
		getters(true, 288, 288, 575, 4),
		getters(false, 288, 288, 576, 5),
		append(mac, getters(true, 304, 304, 608, 4)...),
	} {
		if _, err := datagramRoomFromGetters(code); err == nil {
			t.Fatalf("accepted ambiguous or incomplete getters %x", code)
		}
	}
}
