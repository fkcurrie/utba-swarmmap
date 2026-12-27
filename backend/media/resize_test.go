// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package media

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"testing"
)

func TestDownscalePhoto(t *testing.T) {
	t.Run("oversized PNG is scaled within maxDim", func(t *testing.T) {
		img := image.NewRGBA(image.Rect(0, 0, 2000, 1000))
		for y := 0; y < 1000; y += 50 {
			for x := 0; x < 2000; x += 50 {
				img.Set(x, y, color.RGBA{R: 220, G: 160, B: 40, A: 255})
			}
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}

		out, ct, err := DownscalePhoto(&buf, 800, 80)
		if err != nil {
			t.Fatalf("DownscalePhoto failed: %v", err)
		}
		if ct != "image/jpeg" {
			t.Fatalf("expected image/jpeg, got %s", ct)
		}
		decoded, err := jpeg.Decode(bytes.NewReader(out))
		if err != nil {
			t.Fatalf("decode output jpeg: %v", err)
		}
		if decoded.Bounds().Dx() != 800 || decoded.Bounds().Dy() != 400 {
			t.Fatalf("unexpected dimensions %dx%d, want 800x400", decoded.Bounds().Dx(), decoded.Bounds().Dy())
		}
	})

	t.Run("small image keeps dimensions", func(t *testing.T) {
		img := image.NewRGBA(image.Rect(0, 0, 320, 240))
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		out, _, err := DownscalePhoto(&buf, 1600, 82)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := jpeg.Decode(bytes.NewReader(out))
		if err != nil {
			t.Fatal(err)
		}
		if decoded.Bounds().Dx() != 320 || decoded.Bounds().Dy() != 240 {
			t.Fatalf("expected 320x240, got %dx%d", decoded.Bounds().Dx(), decoded.Bounds().Dy())
		}
	})

	t.Run("invalid data returns ErrUnsupported", func(t *testing.T) {
		if _, _, err := DownscalePhoto(bytes.NewBufferString("not an image"), 800, 80); err == nil {
			t.Fatal("expected error for invalid image bytes")
		}
	})

	t.Run("IsVideoContentType", func(t *testing.T) {
		if !IsVideoContentType("video/mp4") || !IsVideoContentType("VIDEO/webm") {
			t.Fatal("expected video MIME types to return true")
		}
		if IsVideoContentType("image/jpeg") {
			t.Fatal("expected image/jpeg to return false")
		}
	})
}
