package bot

import (
	"bytes"
	"image/png"
	"strings"
	"testing"
)

func TestQRCodePNGGeometry(t *testing.T) {
	url := "http://dns.example.com:8111/ios-dot.mobileconfig"
	modules, err := QRCodeModules(url)
	if err != nil {
		t.Fatal(err)
	}
	pngBytes, err := QRCodePNG(url)
	if err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(bytes.NewReader(pngBytes))
	if err != nil {
		t.Fatalf("PNG does not decode: %v", err)
	}
	wantSize := (modules + 2*QRQuietModules) * QRModulePixels
	if img.Bounds().Dx() != wantSize || img.Bounds().Dy() != wantSize {
		t.Fatalf("PNG size %dx%d, want %dx%d (modules=%d, -s 8 -m 2)",
			img.Bounds().Dx(), img.Bounds().Dy(), wantSize, wantSize, modules)
	}
	if QRModulePixels != 8 || QRQuietModules != 2 {
		t.Fatal("QR geometry constants drifted from qrencode -s 8 -m 2")
	}
	// Pixel sampling: the centre of each module must match the Bitmap.
	bitmap, err := QRCodeBitmap(url)
	if err != nil {
		t.Fatal(err)
	}
	for y, row := range bitmap {
		for x, dark := range row {
			px := (x+QRQuietModules)*QRModulePixels + QRModulePixels/2
			py := (y+QRQuietModules)*QRModulePixels + QRModulePixels/2
			r, g, b, _ := img.At(px, py).RGBA()
			isDark := r < 0x8000 && g < 0x8000 && b < 0x8000
			if isDark != dark {
				t.Fatalf("module (%d,%d): PNG dark=%v bitmap dark=%v", x, y, isDark, dark)
			}
		}
	}
	// Quiet zone must be white: sample the top-left corner.
	r, _, _, _ := img.At(0, 0).RGBA()
	if r < 0x8000 {
		t.Fatal("quiet zone is not white")
	}
}

func TestQRCodePNGDiffersPerURL(t *testing.T) {
	a, err := QRCodePNG("http://a.example.com:8111/ios-dot.mobileconfig")
	if err != nil {
		t.Fatal(err)
	}
	b, err := QRCodePNG("http://b.example.com:8111/ios-dot.mobileconfig")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("different URLs produced identical PNGs")
	}
}

func TestRenderQRCodeANSI(t *testing.T) {
	out, err := RenderQRCodeANSI("http://dns.example.com:8111/ios-dot.mobileconfig")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out, "\n")
	modules, _ := QRCodeModules("http://dns.example.com:8111/ios-dot.mobileconfig")
	wantLines := modules + 2*QRQuietModules
	if len(lines) != wantLines {
		t.Fatalf("ANSI has %d lines, want %d", len(lines), wantLines)
	}
	wantWidth := (modules + 2*QRQuietModules) * 2 // two chars per module
	for i, line := range lines {
		if len([]rune(line)) != wantWidth {
			t.Fatalf("line %d width %d, want %d", i, len([]rune(line)), wantWidth)
		}
	}
	if !strings.Contains(out, "██") {
		t.Fatal("ANSI rendering has no dark modules")
	}
}

func TestIOSCaption(t *testing.T) {
	want := "📱 <b>iOS DoT 描述文件</b>\n扫码安装(仅蜂窝网启用):\n<code>http://dns.example.com:8111/ios-dot.mobileconfig</code>"
	if got := IOSCaption("http://dns.example.com:8111/ios-dot.mobileconfig"); got != want {
		t.Fatalf("caption = %q", got)
	}
	if got := IOSProfileURL("dns.example.com"); got != "http://dns.example.com:8111/ios-dot.mobileconfig" {
		t.Fatalf("profile URL = %q", got)
	}
}
