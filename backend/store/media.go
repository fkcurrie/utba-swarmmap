// Copyright (c) 2026 Frank Currie (frank@sfle.ca)

package store

import (
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
)

type mediaKind string

const (
	mediaJPEG mediaKind = "jpeg"
	mediaPNG  mediaKind = "png"
	mediaGIF  mediaKind = "gif"
	mediaWebP mediaKind = "webp"
	mediaHEIF mediaKind = "heif"
	mediaMP4  mediaKind = "mp4"
	mediaMOV  mediaKind = "mov"
	media3GP  mediaKind = "3gp"
	mediaWebM mediaKind = "webm"
	mediaAVI  mediaKind = "avi"
	mediaOGG  mediaKind = "ogg"
	mediaMPEG mediaKind = "mpeg"
	mediaTS   mediaKind = "ts"
)

type extRule struct {
	contentType string
	allowed     []mediaKind
}

var allowedUploadRules = map[string]extRule{
	".jpg":  {contentType: "image/jpeg", allowed: []mediaKind{mediaJPEG}},
	".jpeg": {contentType: "image/jpeg", allowed: []mediaKind{mediaJPEG}},
	".png":  {contentType: "image/png", allowed: []mediaKind{mediaPNG}},
	".gif":  {contentType: "image/gif", allowed: []mediaKind{mediaGIF}},
	".webp": {contentType: "image/webp", allowed: []mediaKind{mediaWebP}},
	".heic": {contentType: "image/heic", allowed: []mediaKind{mediaHEIF}},
	".heif": {contentType: "image/heif", allowed: []mediaKind{mediaHEIF}},
	".mp4":  {contentType: "video/mp4", allowed: []mediaKind{mediaMP4}},
	".m4v":  {contentType: "video/mp4", allowed: []mediaKind{mediaMP4}},
	".mov":  {contentType: "video/quicktime", allowed: []mediaKind{mediaMOV, mediaMP4}},
	".3gp":  {contentType: "video/3gpp", allowed: []mediaKind{media3GP, mediaMP4}},
	".webm": {contentType: "video/webm", allowed: []mediaKind{mediaWebM}},
	".mkv":  {contentType: "video/x-matroska", allowed: []mediaKind{mediaWebM}},
	".avi":  {contentType: "video/x-msvideo", allowed: []mediaKind{mediaAVI}},
	".mpeg": {contentType: "video/mpeg", allowed: []mediaKind{mediaMPEG}},
	".mpg":  {contentType: "video/mpeg", allowed: []mediaKind{mediaMPEG}},
	".ogv":  {contentType: "video/ogg", allowed: []mediaKind{mediaOGG}},
	".ts":   {contentType: "video/mp2t", allowed: []mediaKind{mediaTS}},
}

func detectMediaKind(header []byte) mediaKind {
	switch http.DetectContentType(header) {
	case "image/jpeg":
		return mediaJPEG
	case "image/png":
		return mediaPNG
	case "image/gif":
		return mediaGIF
	case "image/webp":
		return mediaWebP
	case "video/mp4":
		return mediaMP4
	case "video/webm":
		return mediaWebM
	case "video/ogg":
		return mediaOGG
	case "video/avi", "video/x-msvideo":
		return mediaAVI
	}

	if len(header) >= 12 && string(header[4:8]) == "ftyp" {
		brand := strings.ToLower(string(header[8:12]))
		switch {
		case brand == "heic", brand == "heix", brand == "hevc", brand == "hevx", brand == "mif1", brand == "msf1":
			return mediaHEIF
		case brand == "qt  ":
			return mediaMOV
		case strings.HasPrefix(brand, "3gp"), strings.HasPrefix(brand, "3g2"):
			return media3GP
		case brand == "isom", brand == "iso2", brand == "mp41", brand == "mp42", brand == "m4v ", brand == "avc1", brand == "dash":
			return mediaMP4
		}
	}
	if len(header) >= 4 && header[0] == 0x1A && header[1] == 0x45 && header[2] == 0xDF && header[3] == 0xA3 {
		return mediaWebM // EBML container (WebM / MKV)
	}
	if len(header) >= 12 && string(header[0:4]) == "RIFF" {
		switch string(header[8:12]) {
		case "AVI ":
			return mediaAVI
		case "WEBP":
			return mediaWebP
		}
	}
	if len(header) >= 4 && string(header[0:4]) == "OggS" {
		return mediaOGG
	}
	if len(header) >= 4 && header[0] == 0x00 && header[1] == 0x00 && header[2] == 0x01 && (header[3] == 0xBA || header[3] == 0xB3) {
		return mediaMPEG
	}
	// Require 3 consecutive MPEG-TS 188-byte packet sync bytes (0x47).
	if len(header) >= 377 && header[0] == 0x47 && header[188] == 0x47 && header[376] == 0x47 {
		return mediaTS
	}
	return ""
}

// AllowedUploadContentType returns the canonical MIME type and normalised extension
// for an allowlisted image or video filename, or an error if unsupported.
func AllowedUploadContentType(filename string) (string, string, error) {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(filename)))
	rule, ok := allowedUploadRules[ext]
	if !ok {
		return "", "", fmt.Errorf("file %s has unsupported extension %s", filename, ext)
	}
	return rule.contentType, ext, nil
}

// ValidateMediaHeader verifies filename extension and leading magic bytes agree
// on an allowed image or video format.
func ValidateMediaHeader(filename string, header []byte) (string, string, error) {
	ext := strings.ToLower(filepath.Ext(filename))
	rule, ok := allowedUploadRules[ext]
	if !ok {
		return "", "", fmt.Errorf("file %s has unsupported extension %s", filename, ext)
	}
	kind := detectMediaKind(header)
	if kind == "" {
		return "", "", fmt.Errorf("file %s has unsupported or spoofed media content (extension: %s)", filename, ext)
	}
	for _, allowed := range rule.allowed {
		if kind == allowed {
			return rule.contentType, ext, nil
		}
	}
	return "", "", fmt.Errorf("file %s content (%s) does not match extension %s", filename, kind, ext)
}
