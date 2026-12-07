// fuzz_rfb_server.cc — the RFB server side of a VNC connection, fed the raw client byte stream.
//
// A remote VNC client controls every byte that rfb::SConnection reads: the protocol version line,
// the security-type choice, ClientInit and then every client message SMsgReader::readMsg()
// decodes (SetPixelFormat, SetEncodings, SetDesktopSize, ClientCutText, BinaryClipboard (zlib),
// QEMU, WebRTC signalling, UnixRelay, VideoEncoders, stats, touch, fence, ...).
//
// The input is that stream, in a MemInStream. SecurityTypes is set to None (as for a server run
// with `-SecurityTypes None`), so no password is needed and the message parser is reachable.
// The connection is a minimal SConnection subclass: SConnection's own handlers are kept, and the
// callbacks SMsgHandler leaves pure virtual (they hand events to the X server in Xvnc) are no-ops.
// ConnParams::readVersion() polls checkNoWait(1) once more after the 12-byte version line, and
// MemInStream throws EndOfStream there, so an input must carry at least one byte past it.
// processMsg() runs until the input is used up (rdr::EndOfStream) or the parser rejects it
// (rdr::Exception, which a real server answers by closing the connection).
//
// State: nothing is kept between inputs. Each input gets a new SConnection, streams and
// SSecurity. The only process-wide state is the SecurityTypes parameter, set once in
// LLVMFuzzerInitialize and never changed by the code under test.
#include <stddef.h>
#include <stdint.h>

#include <rdr/Exception.h>
#include <rdr/MemInStream.h>
#include <rdr/MemOutStream.h>
#include <rfb/Configuration.h>
#include <rfb/LogWriter.h>
#include <rfb/SConnection.h>

namespace {

class FuzzSConnection : public rfb::SConnection {
public:
  void setDesktopSize(int, int, const rfb::ScreenSet&) override {}
  void directMouseEvent(int, int, int, int, int) override {}
  void touchEvent(int, int, int, uint32_t) override {}
  void sendStats(const bool) override {}
  void sendNetworkStats() override {}
  void sendSystemStats() override {}
  void handleFrameStats(rdr::U32, rdr::U32) override {}
  void handleLatencyMeasurementRequest(uint32_t) override {}
  bool canChangeKasmSettings() const override { return true; }
  void subscribeUnixRelay(const char*) override {}
  void unixRelay(const char*, const rdr::U8*, const unsigned) override {}
  void videoEncodersRequest(const std::vector<int32_t>&) override {}
};

}  // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  // As Xvnc does at startup, make the server parameters settable, then apply the server's
  // -SecurityTypes None option, which offers the client no authentication step.
  // (Logging stays off: no LogWriter is bound to an output.)
  rfb::Configuration::enableServerParams();
  if (!rfb::Configuration::setParam("SecurityTypes", "None")) __builtin_trap();
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  rdr::MemInStream in(data, size);
  rdr::MemOutStream out;
  FuzzSConnection conn;
  conn.setStreams(&in, &out);
  try {
    conn.initialiseProtocol();
    // Each processMsg() consumes at least one byte or throws, so this ends.
    for (int i = 0; i < 100000 && conn.state() != rfb::SConnection::RFBSTATE_INVALID; i++) {
      conn.processMsg();
      // Mirror the server: discard what was sent to the client so the buffer stays small.
      out.clear();
    }
  } catch (rdr::Exception&) {
    // EndOfStream (input used up) or a protocol error: the server closes the connection.
  }
  return 0;
}
