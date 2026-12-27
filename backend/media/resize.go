// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package media

import (
	"bytes"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif" // Register GIF decoder for image.Decode.
	"image/jpeg"
	_ "image/png" // Register PNG decoder for image.Decode.
	"io"
	"strings"
)

const (
	// DefaultMaxDimension caps the longest edge of resized report photos.
	DefaultMaxDimension = 1600
	// DefaultJPEGQuality keeps typical report photos around 200-350 KB without CGO/libwebp.
	DefaultJPEGQuality = 82
	// MaxImagePixels guards against decompression bombs (40 MP).
	MaxImagePixels = 40_000_000
)

var (
	ErrImageTooLarge = errors.New("image pixel dimensions exceed maximum limit")
	ErrUnsupported   = errors.New("unsupported media format for resize")
)

// IsVideoContentType returns true for video MIME types that should pass through untouched.
func IsVideoContentType(contentType string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "video/")
}

// DownscalePhoto decodes a JPEG/PNG/GIF image (with decompression-bomb guard),
// downscales it proportionally if either edge exceeds maxDim using pure-Go bilinear
// interpolation (zero CGO), and re-encodes it as JPEG.
func DownscalePhoto(r io.Reader, maxDim, quality int) ([]byte, string, error) {
	if maxDim <= 0 {
		maxDim = DefaultMaxDimension
	}
	if quality <= 0 || quality > 100 {
		quality = DefaultJPEGQuality
	}

	raw, err := io.ReadAll(io.LimitReader(r, 100<<20))
	if err != nil {
		return nil, "", err
	}

	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUnsupported, err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || int64(cfg.Width)*int64(cfg.Height) > MaxImagePixels {
		return nil, "", ErrImageTooLarge
	}

	src, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrUnsupported, err)
	}

	dst := resizeIfNeeded(src, maxDim)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, dst, &jpeg.Options{Quality: quality}); err != nil {
		return nil, "", err
	}
	return out.Bytes(), "image/jpeg", nil
}

func resizeIfNeeded(src image.Image, maxDim int) image.Image {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= maxDim && h <= maxDim {
		return src
	}
	var nw, nh int
	if w >= h {
		nw = maxDim
		nh = (h * maxDim) / w
	} else {
		nh = maxDim
		nw = (w * maxDim) / h
	}
	if nw < 1 {
		nw = 1
	}
	if nh < 1 {
		nh = 1
	}

	dst := image.NewRGBA(image.Rect(0, 0, nw, nh))
	for y := 0; y < nh; y++ {
		sy := float64(y) * float64(h-1) / float64(max1(nh-1))
		y0 := int(sy)
		y1 := minInt(y0+1, h-1)
		fy := sy - float64(y0)
		for x := 0; x < nw; x++ {
			sx := float64(x) * float64(w-1) / float64(max1(nw-1))
			x0 := int(sx)
			x1 := minInt(x0+1, w-1)
			fx := sx - float64(x0)

			c00 := color.RGBAModel.Convert(src.At(b.Min.X+x0, b.Min.Y+y0)).(color.RGBA)
			c10 := color.RGBAModel.Convert(src.At(b.Min.X+x1, b.Min.Y+y0)).(color.RGBA)
			c01 := color.RGBAModel.Convert(src.At(b.Min.X+x0, b.Min.Y+y1)).(color.RGBA)
			c11 := color.RGBAModel.Convert(src.At(b.Min.X+x1, b.Min.Y+y1)).(color.RGBA)

			dst.SetRGBA(x, y, color.RGBA{
				R: lerpByte(c00.R, c10.R, c01.R, c11.R, fx, fy),
				G: lerpByte(c00.G, c10.G, c01.G, c11.G, fx, fy),
				B: lerpByte(c00.B, c10.B, c01.B, c11.B, fx, fy),
				A: 255,
			})
		}
	}
	return dst
}

func lerpByte(c00, c10, c01, c11 uint8, fx, fy float64) uint8 {
	top := float64(c00)*(1-fx) + float64(c10)*fx
	bot := float64(c01)*(1-fx) + float64(c11)*fx
	val := top*(1-fy) + bot*fy
	if val < 0 {
		return 0
	}
	if val > 255 {
		return 255
	}
	return uint8(val + 0.5)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func max1(v int) int {
	if v < 1 {
		return 1
	}
	return v
}
