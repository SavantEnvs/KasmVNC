// rfb_stubs.cc — the one librfb symbol the RFB server harness needs from a source it doesn't compile.
//
// SConnection::setEncodings() calls the static EncodeManager::supported(). Its translation unit,
// common/rfb/EncodeManager.cxx, is the whole encoder pipeline (TBB, FFmpeg/VAAPI, libyuv, libwebp,
// libjpeg-turbo, the KasmVideo encoders) and none of it runs while parsing client messages.
// This is a verbatim copy of upstream's definition (EncodeManager.cxx, "bool
// EncodeManager::supported(int encoding)"), so the harness's behaviour is unchanged.
#include <rfb/EncodeManager.h>
#include <rfb/encodings.h>

bool rfb::EncodeManager::supported(int encoding)
{
  switch (encoding) {
  case encodingRaw:
  case encodingRRE:
  case encodingHextile:
  case encodingZRLE:
  case encodingTight:
    return true;
  default:
    return false;
  }
}
