/// Pure-Dart Evan Wallace ThumbHash decoder for instant inline photo
/// placeholders before the encrypted blob is fetched (spec/media.md §3, §7).
library;

import 'dart:math' as math;
import 'dart:typed_data';

/// Decoded RGBA image from a ThumbHash preview.
class ThumbHashImage {
  const ThumbHashImage({
    required this.width,
    required this.height,
    required this.rgba,
  });

  final int width;
  final int height;
  final Uint8List rgba;
}

/// Approximate aspect ratio (width / height) encoded in [hash], or null if invalid.
double? thumbHashAspectRatio(Uint8List hash) {
  if (hash.length < 5) return null;
  final header = hash[3] | (hash[4] << 8);
  final hasAlpha = (hash[2] & 0x80) != 0;
  final isLandscape = (hash[4] & 0x80) != 0;
  final lx = isLandscape ? (hasAlpha ? 5 : 7) : (header & 7);
  final ly = isLandscape ? (header & 7) : (hasAlpha ? 5 : 7);
  if (lx == 0 || ly == 0) return null;
  return lx / ly;
}

/// Decodes a ThumbHash byte array into an RGBA image, or returns null if
/// [hash] is empty or malformed.
ThumbHashImage? decodeThumbHash(Uint8List hash) {
  if (hash.length < 5) return null;

  final header24 = hash[0] | (hash[1] << 8) | (hash[2] << 16);
  final header16 = hash[3] | (hash[4] << 8);
  final lDc = (header24 & 63) / 63.0;
  final pDc = ((header24 >> 6) & 63) / 31.5 - 1.0;
  final qDc = ((header24 >> 12) & 63) / 31.5 - 1.0;
  final lScale = ((header24 >> 18) & 31) / 31.0;
  final hasAlpha = (header24 >> 23) != 0;
  final pScale = ((header16 >> 3) & 63) / 63.0;
  final qScale = ((header16 >> 9) & 63) / 63.0;
  final isLandscape = (header16 >> 15) != 0;
  final lx = math.max(3, isLandscape ? (hasAlpha ? 5 : 7) : (header16 & 7));
  final ly = math.max(3, isLandscape ? (header16 & 7) : (hasAlpha ? 5 : 7));

  if (hasAlpha && hash.length < 6) return null;
  final aDc = hasAlpha ? (hash[5] & 15) / 15.0 : 1.0;
  final aScale = hasAlpha ? (hash[5] >> 4) / 15.0 : 1.0;

  final acStart = hasAlpha ? 6 : 5;
  var acIndex = 0;

  List<double>? decodeChannel(int nx, int ny, double scale) {
    final ac = <double>[];
    for (var cy = 0; cy < ny; cy++) {
      var cx = cy > 0 ? 0 : 1;
      while (cx * ny < nx * (ny - cy)) {
        final byteIdx = acStart + (acIndex >> 1);
        if (byteIdx >= hash.length) return null;
        final nibble = (hash[byteIdx] >> ((acIndex & 1) << 2)) & 15;
        ac.add((nibble / 7.5 - 1.0) * scale);
        acIndex++;
        cx++;
      }
    }
    return ac;
  }

  final lAc = decodeChannel(lx, ly, lScale);
  final pAc = decodeChannel(3, 3, pScale * 1.25);
  final qAc = decodeChannel(3, 3, qScale * 1.25);
  final aAc = hasAlpha ? decodeChannel(5, 5, aScale) : const <double>[];
  if (lAc == null || pAc == null || qAc == null || aAc == null) return null;

  final ratio = thumbHashAspectRatio(hash);
  if (ratio == null || ratio <= 0) return null;
  final w = (ratio > 1 ? 32 : 32 * ratio).round().clamp(1, 32);
  final h = (ratio > 1 ? 32 / ratio : 32).round().clamp(1, 32);
  final rgba = Uint8List(w * h * 4);

  final fx = Float64List(math.max(lx, 5));
  final fy = Float64List(math.max(ly, 5));

  var out = 0;
  for (var y = 0; y < h; y++) {
    for (var x = 0; x < w; x++) {
      var l = lDc;
      var p = pDc;
      var q = qDc;
      var a = aDc;

      final maxX = math.max(lx, hasAlpha ? 5 : 3);
      final maxY = math.max(ly, hasAlpha ? 5 : 3);
      for (var cx = 0; cx < maxX; cx++) {
        fx[cx] = math.cos(math.pi / w * (x + 0.5) * cx);
      }
      for (var cy = 0; cy < maxY; cy++) {
        fy[cy] = math.cos(math.pi / h * (y + 0.5) * cy);
      }

      var j = 0;
      for (var cy = 0; cy < ly; cy++) {
        final fy2 = fy[cy] * 2.0;
        var cx = cy > 0 ? 0 : 1;
        while (cx * ly < lx * (ly - cy)) {
          l += lAc[j++] * fx[cx] * fy2;
          cx++;
        }
      }

      j = 0;
      for (var cy = 0; cy < 3; cy++) {
        final fy2 = fy[cy] * 2.0;
        var cx = cy > 0 ? 0 : 1;
        while (cx * 3 < 3 * (3 - cy)) {
          final f = fx[cx] * fy2;
          p += pAc[j] * f;
          q += qAc[j] * f;
          j++;
          cx++;
        }
      }

      if (hasAlpha) {
        j = 0;
        for (var cy = 0; cy < 5; cy++) {
          final fy2 = fy[cy] * 2.0;
          var cx = cy > 0 ? 0 : 1;
          while (cx * 5 < 5 * (5 - cy)) {
            a += aAc[j++] * fx[cx] * fy2;
            cx++;
          }
        }
      }

      final b = l - 2.0 / 3.0 * p;
      final r = (3.0 * l - b + q) / 2.0;
      final g = r - q;
      rgba[out++] = (r.clamp(0.0, 1.0) * 255.0).round();
      rgba[out++] = (g.clamp(0.0, 1.0) * 255.0).round();
      rgba[out++] = (b.clamp(0.0, 1.0) * 255.0).round();
      rgba[out++] = (a.clamp(0.0, 1.0) * 255.0).round();
    }
  }

  return ThumbHashImage(width: w, height: h, rgba: rgba);
}

/// Decodes [hash] into an uncompressed 32-bit BGRA BMP suitable for synchronous
/// rendering via `Image.memory`, or null if [hash] is invalid.
Uint8List? thumbHashToBmp(Uint8List hash) {
  final img = decodeThumbHash(hash);
  if (img == null) return null;
  final w = img.width;
  final h = img.height;
  final pixelBytes = w * h * 4;
  const headerSize = 54;
  final fileSize = headerSize + pixelBytes;
  final out = Uint8List(fileSize);
  final bd = ByteData.sublistView(out);

  // BITMAPFILEHEADER (14 bytes)
  out[0] = 0x42; // 'B'
  out[1] = 0x4D; // 'M'
  bd.setUint32(2, fileSize, Endian.little);
  bd.setUint32(10, headerSize, Endian.little);

  // BITMAPINFOHEADER (40 bytes) — negative height for top-down rows.
  bd.setUint32(14, 40, Endian.little);
  bd.setInt32(18, w, Endian.little);
  bd.setInt32(22, -h, Endian.little);
  bd.setUint16(26, 1, Endian.little); // planes
  bd.setUint16(28, 32, Endian.little); // bits per pixel (BGRA)
  bd.setUint32(30, 0, Endian.little); // BI_RGB
  bd.setUint32(34, pixelBytes, Endian.little);

  var src = 0;
  var dst = headerSize;
  for (var i = 0; i < w * h; i++) {
    final r = img.rgba[src++];
    final g = img.rgba[src++];
    final b = img.rgba[src++];
    final a = img.rgba[src++];
    out[dst++] = b;
    out[dst++] = g;
    out[dst++] = r;
    out[dst++] = a;
  }
  return out;
}
