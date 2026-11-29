package bot

import (
	"bytes"
	"html"
	"image"
	"image/color"
	"image/png"
	"strings"

	"github.com/skip2/go-qrcode"
)

// QR code rendering, matching the original qrencode invocation:
//   qrencode -o <png> -s 8 -m 2 <url>
// i.e. error-correction level Low (qrencode's default), 8 px per module
// and a 2-module quiet zone on each side.
//
// go-qrcode's default bitmap carries a 4-module quiet zone, so we build
// the code with DisableBorder and draw the 2-module margin ourselves;
// the resulting PNG is exactly (modules + 4) * 8 pixels square.

const (
	// QRModulePixels is qrencode -s 8.
	QRModulePixels = 8
	// QRQuietModules is qrencode -m 2.
	QRQuietModules = 2
)

// IOSCaption is the fixed caption for the iOS profile QR photo
// (tgbot.py op_ios_send / op_ios_send_inline).
func IOSCaption(url string) string {
	return "📱 <b>iOS DoT 描述文件</b>\n扫码安装(仅蜂窝网启用):\n<code>" + html.EscapeString(url) + "</code>"
}

// IOSProfileURL builds the profile URL for a DoT domain.
func IOSProfileURL(domain string) string {
	return "http://" + domain + ":8111/ios-dot.mobileconfig"
}

// QRCodeBitmap returns the module matrix for text (no quiet zone):
// bitmap[y][x] is true for a dark module.
func QRCodeBitmap(text string) ([][]bool, error) {
	q, err := qrcode.New(text, qrcode.Low)
	if err != nil {
		return nil, err
	}
	q.DisableBorder = true
	return q.Bitmap(), nil
}

// QRCodePNG renders text as a PNG with 8 px modules and a 2-module
// quiet zone, i.e. the qrencode -s 8 -m 2 geometry.
func QRCodePNG(text string) ([]byte, error) {
	bitmap, err := QRCodeBitmap(text)
	if err != nil {
		return nil, err
	}
	modules := len(bitmap)
	size := (modules + 2*QRQuietModules) * QRModulePixels
	img := image.NewPaletted(image.Rect(0, 0, size, size), color.Palette{color.White, color.Black})
	// Paletted default is index 0 (white); paint dark modules.
	for y, row := range bitmap {
		for x, dark := range row {
			if !dark {
				continue
			}
			for dy := 0; dy < QRModulePixels; dy++ {
				for dx := 0; dx < QRModulePixels; dx++ {
					img.SetColorIndex((x+QRQuietModules)*QRModulePixels+dx, (y+QRQuietModules)*QRModulePixels+dy, 1)
				}
			}
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// RenderQRCodeANSI renders text as an ANSI-free character picture
// (two characters per module, with the same 2-module quiet zone),
// for the installer's ios-dot.qr.txt (M12). Each dark module is "██",
// each light module two spaces.
func RenderQRCodeANSI(text string) (string, error) {
	bitmap, err := QRCodeBitmap(text)
	if err != nil {
		return "", err
	}
	modules := len(bitmap)
	var b strings.Builder
	blank := strings.Repeat("  ", modules+2*QRQuietModules)
	for i := 0; i < QRQuietModules; i++ {
		b.WriteString(blank + "\n")
	}
	for _, row := range bitmap {
		b.WriteString(strings.Repeat("  ", QRQuietModules))
		for _, dark := range row {
			if dark {
				b.WriteString("██")
			} else {
				b.WriteString("  ")
			}
		}
		b.WriteString(strings.Repeat("  ", QRQuietModules) + "\n")
	}
	for i := 0; i < QRQuietModules; i++ {
		b.WriteString(blank + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// QRCodeModules returns the number of modules per side for text
// (version-dependent), for size checks in tests.
func QRCodeModules(text string) (int, error) {
	bitmap, err := QRCodeBitmap(text)
	if err != nil {
		return 0, err
	}
	return len(bitmap), nil
}
