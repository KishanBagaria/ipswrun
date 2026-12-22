// Messages keeps and sends some of what it does as gzip data.
#import <Foundation/Foundation.h>
#import <zlib.h>

// What gzip data holds, or nil for data that is not whole gzip.
static NSData *gunzip(NSData *data) {
    z_stream z = {.next_in = (Bytef *)data.bytes, .avail_in = (uInt)data.length};
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) return nil;
    NSMutableData *out = [NSMutableData new];
    Bytef part[16384];
    int status;
    do {
        z.next_out = part, z.avail_out = sizeof part;
        status = inflate(&z, Z_NO_FLUSH);
        [out appendBytes:part length:sizeof part - z.avail_out];
    } while (status == Z_OK);
    inflateEnd(&z);
    return status == Z_STREAM_END ? out : nil;
}
