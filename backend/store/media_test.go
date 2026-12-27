// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import "testing"

func TestValidateMediaHeader(t *testing.T) {
	tsFake := make([]byte, 200)
	tsFake[0] = 'G'
	tsFake[188] = 'G'

	tsValid := make([]byte, 380)
	tsValid[0] = 0x47
	tsValid[188] = 0x47
	tsValid[376] = 0x47

	cases := []struct {
		name     string
		filename string
		header   []byte
		wantErr  bool
	}{
		{"valid jpeg", "photo.JPG", []byte{0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0, 1}, false},
		{"valid mp4", "clip.mp4", []byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'}, false},
		{"mismatched ext gif as mp4", "clip.mp4", []byte("GIF89a\x01\x00\x01\x00"), true},
		{"two sync byte fake ts rejected", "fake.ts", tsFake, true},
		{"three sync byte valid ts accepted", "real.ts", tsValid, false},
		{"svg rejected", "x.svg", []byte("<svg></svg>"), true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ValidateMediaHeader(tc.filename, tc.header)
			if (err != nil) != tc.wantErr {
				t.Errorf("%s: err=%v wantErr=%v", tc.name, err, tc.wantErr)
			}
		})
	}
}
