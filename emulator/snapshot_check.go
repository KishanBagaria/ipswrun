package emulator

import (
	"fmt"
	"reflect"
)

// nilElement is the path to the first nil pointer kept in a slice or map of v, which gob cannot
// encode, or "".
func nilElement(v reflect.Value, path string) string {
	isNil := func(e reflect.Value) bool {
		return (e.Kind() == reflect.Pointer || e.Kind() == reflect.Interface) && e.IsNil()
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return nilElement(v.Elem(), path)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if f := v.Type().Field(i); f.IsExported() {
				if p := nilElement(v.Field(i), path+"."+f.Name); p != "" {
					return p
				}
			}
		}
	case reflect.Slice, reflect.Array:
		switch v.Type().Elem().Kind() {
		case reflect.Pointer, reflect.Interface, reflect.Struct, reflect.Slice, reflect.Array, reflect.Map:
		default:
			return "" // bytes and numbers hold no pointers
		}
		for i := 0; i < v.Len(); i++ {
			at := fmt.Sprintf("%s[%d]", path, i)
			if isNil(v.Index(i)) {
				return at
			}
			if p := nilElement(v.Index(i), at); p != "" {
				return p
			}
		}
	case reflect.Map:
		for iter := v.MapRange(); iter.Next(); {
			at := fmt.Sprintf("%s[%v]", path, iter.Key())
			if isNil(iter.Value()) {
				return at
			}
			if p := nilElement(iter.Value(), at); p != "" {
				return p
			}
		}
	}
	return ""
}
