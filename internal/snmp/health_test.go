package snmp

import "testing"

func TestEntitySensorValues(t *testing.T) {
	for _, tc := range []struct {
		name           string
		kind, scale    uint32
		precision, raw int
		want           *float64
	}{
		{"degrees in tenths", 8, 9, 1, 237, ptr(23.7)}, {"negative Celsius", 8, 9, 1, -24, ptr(-2.4)}, {"milliamp", 5, 8, 0, 1200, ptr(1.2)}, {"significant digits", 7, 9, -2, 100, ptr(100.0)}, {"overflow", 8, 9, 0, 1000000000, nil}, {"bad scale", 8, 0, 0, 2, nil}, {"invalid RH", 9, 9, 0, 101, nil}, {"zero humidity", 9, 9, 0, 0, ptr(0.0)}, {"other sensor", 1, 9, 0, 100, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, n := sensorValue(tc.kind, tc.scale, tc.precision, tc.raw)
			if n == nil && tc.want == nil {
				return
			}
			if n == nil || tc.want == nil || *n-*tc.want > 1e-9 || *tc.want-*n > 1e-9 {
				t.Fatalf("wrong value %v", n)
			}
		})
	}
}
