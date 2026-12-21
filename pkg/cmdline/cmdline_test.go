package cmdline

import "testing"

func TestSplit(t *testing.T) {
	tests := []struct {
		in      string
		want    []string
		wantErr bool
	}{
		{in: "echo hello", want: []string{"echo", "hello"}},
		{in: `echo "hello world"`, want: []string{"echo", "hello world"}},
		{in: "echo 'hello world'", want: []string{"echo", "hello world"}},
		{in: `echo a\ b`, want: []string{"echo", "a b"}},
		{in: `echo "a\"b"`, want: []string{"echo", `a"b`}},
		{in: `echo "unterminated`, wantErr: true},
		{in: `echo a\`, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			got, err := Split(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got nil (tokens=%v)", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("len(tokens)=%d want %d (tokens=%v)", len(got), len(tc.want), got)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("token[%d]=%q want %q (tokens=%v)", i, got[i], tc.want[i], got)
				}
			}
		})
	}
}
