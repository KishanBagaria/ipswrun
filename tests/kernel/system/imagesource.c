// A picture read by ImageIO (CGImageSource): its type, how many pictures it holds, the size and
// depth its properties give, and the picture drawn from it. On macOS 27.3 ImageIO asks ASRKit
// before it reads one, which asks the sandbox whether the process may enter its parser
// (asr-parser-enter).
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <stdio.h>

// A PNG three wide and two high, of eight bits a channel with alpha.
static const unsigned char png[] = {0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
	0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02, 0x08, 0x06, 0x00, 0x00, 0x00, 0x9d, 0x74, 0x66, 0x1a, 0x00, 0x00, 0x00, 0x1b,
	0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0x60, 0x38, 0xf1, 0x3f, 0x00, 0x88, 0x17, 0x00, 0x31, 0x03, 0x43, 0x05, 0x90,
	0x03, 0xc4, 0x0b, 0x80, 0x18, 0x00, 0x9f, 0x75, 0x0d, 0xf3, 0x38, 0x6c, 0x9e, 0x83, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
	0x44, 0xae, 0x42, 0x60, 0x82};

static long number(CFDictionaryRef d, CFStringRef key) {
	long n = -1;
	CFNumberRef v = d ? CFDictionaryGetValue(d, key) : NULL;
	if (v) CFNumberGetValue(v, kCFNumberLongType, &n);
	return n;
}

int main(void) {
	CFDataRef data = CFDataCreate(NULL, png, sizeof png);
	CGImageSourceRef source = CGImageSourceCreateWithData(data, NULL);
	if (!source) {
		printf("no source\n");
		return 1;
	}
	char type[128] = "none";
	CFStringRef uti = CGImageSourceGetType(source);
	if (uti) CFStringGetCString(uti, type, sizeof type, kCFStringEncodingUTF8);
	printf("type %s, %zu picture(s), status %d\n", type, CGImageSourceGetCount(source), (int)CGImageSourceGetStatus(source));
	CFDictionaryRef properties = CGImageSourceCopyPropertiesAtIndex(source, 0, NULL);
	printf("properties: %ld by %ld, depth %ld, alpha %s\n", number(properties, kCGImagePropertyPixelWidth),
		number(properties, kCGImagePropertyPixelHeight), number(properties, kCGImagePropertyDepth),
		properties && CFDictionaryGetValue(properties, kCGImagePropertyHasAlpha) == kCFBooleanTrue ? "yes" : "no");
	CGImageRef image = CGImageSourceCreateImageAtIndex(source, 0, NULL);
	if (!image) {
		printf("no picture\n");
		return 1;
	}
	printf("picture: %zu by %zu, %zu bits a pixel\n", CGImageGetWidth(image), CGImageGetHeight(image), CGImageGetBitsPerPixel(image));
	// Its pixels, which is where it is decoded.
	CFDataRef pixels = CGDataProviderCopyData(CGImageGetDataProvider(image));
	if (!pixels) {
		printf("no pixels\n");
		return 1;
	}
	const UInt8 *b = CFDataGetBytePtr(pixels);
	size_t row = CGImageGetBytesPerRow(image);
	printf("pixels: first %d %d %d %d, last %d %d %d %d\n", b[0], b[1], b[2], b[3], b[row + 8], b[row + 9], b[row + 10], b[row + 11]);
	return 0;
}
