package db

import "testing"

func TestNormalizeTaskTimeoutSeconds(t *testing.T) {
	for _, c := range []struct {
		in      int
		want    int
		wantErr bool
	}{
		{0, DefaultTaskTimeoutSeconds, false}, // omitted/0 = finite default
		{-1, 0, false},                        // explicit unlimited opt-out
		{600, 600, false},                     // operator override
		{-2, 0, true},                         // invalid, never silent unlimited
	} {
		got, err := NormalizeTaskTimeoutSeconds(c.in)
		if c.wantErr {
			if err == nil {
				t.Fatalf("NormalizeTaskTimeoutSeconds(%d) = %d, want error", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Fatalf("NormalizeTaskTimeoutSeconds(%d) = %d, %v; want %d", c.in, got, err, c.want)
		}
	}
	if DefaultTaskTimeoutSeconds <= 0 {
		t.Fatal("default task timeout must be finite")
	}
}
