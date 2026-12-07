#!/usr/bin/env bash
#
# mayhem/build.sh — build KasmVNC's fuzz harnesses and the known-answer self test.
#
# Upstream's CMake build cannot be used for these sources: common/network/CMakeLists.txt
# hard-requires static libdatachannel/libjuice/usrsctp/libsrtp2 and the top-level
# CMakeLists needs X11, FFmpeg, TBB, libyuv, libcpuid, ... The fuzzed code (the websocket
# server, the .kasmpasswd parser, the TURN/STUN/WebRTC policy parsers) only needs
# OpenSSL, libcrypt and the vendored cJSON, so its sources are compiled directly.
# The RFB server target (rfb-server) compiles the part of librfb that SConnection/SMsgReader
# reach the same way: it needs zlib, plus TBB's headers (EncodeManager.h includes
# <tbb/task_arena.h>; nothing TBB is called or linked), both Debian packages.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${STANDALONE_FUZZ_MAIN:=/opt/mayhem/StandaloneFuzzTargetMain.c}"
: "${SRC:=/mayhem}"
cd "$SRC"

H="$SRC/mayhem/harnesses"
INC="-I$SRC/common -I$SRC/common/network -I$SRC/unix/kasmvncpasswd"
LIBS="-lssl -lcrypto -lcrypt -lz -lpthread"
CSRC="common/network/websocket.c common/network/websockify.c common/network/jsonescape.c
      common/network/cJSON.c unix/kasmvncpasswd/kasmpasswd.c"
CXXSRC="common/rfb/webrtc/TurnConfig.cxx common/network/StunServer.cxx common/rfb/webrtc/WebRTCPolicy.cxx"
# librfb's RFB server side: the connection state machine, the client-message reader and writer,
# the server security types, and what they call (rdr streams, config, logging, passwords).
RFBC="common/rfb/d3des.c"
RFBCXX="common/rdr/Exception.cxx common/rdr/InStream.cxx common/rdr/ZlibInStream.cxx
        common/rdr/ZlibOutStream.cxx common/rdr/HexOutStream.cxx common/rdr/HexInStream.cxx
        common/rdr/BufferedInStream.cxx common/rdr/RandomStream.cxx common/os/Mutex.cxx
        common/rfb/SConnection.cxx common/rfb/SMsgReader.cxx common/rfb/SMsgWriter.cxx
        common/rfb/SMsgHandler.cxx common/rfb/ConnParams.cxx common/rfb/PixelFormat.cxx
        common/rfb/PixelBuffer.cxx common/rfb/Cursor.cxx common/rfb/Security.cxx
        common/rfb/SecurityServer.cxx common/rfb/SSecurityVncAuth.cxx common/rfb/SSecurityVeNCrypt.cxx
        common/rfb/SSecurityPlain.cxx common/rfb/Password.cxx common/rfb/Configuration.cxx
        common/rfb/LogWriter.cxx common/rfb/Logger.cxx common/rfb/util.cxx common/rfb/encodings.cxx
        common/rfb/ServerCore.cxx common/rfb/webrtc/ImageChannelStream.cxx
        common/rfb/encoders/EncoderConfiguration.cpp"

# compile <outdir> <cflags> : objects for every project source
compile() {
  local out="$1" flags="$2" f
  mkdir -p "$out"
  for f in $CSRC $RFBC; do
    $CC $flags $INC -c "$f" -o "$out/$(basename "$f").o"
  done
  for f in $CXXSRC $RFBCXX; do
    # Cursor.cxx: every connection builds an empty cursor, Cursor(0, 0, Point(), NULL), whose
    # memcpy(dst, NULL, 0) trips UBSan's nonnull-attribute check on any input. Only that check,
    # only in this file, is relaxed; ASan and the rest of UBSan stay on and halting.
    # SMsgReader.cxx: readBinaryClipboard() declares `char tmpmimes[num][32]` and a client that
    # announces zero clipboard entries (num = 0) makes it a zero-length VLA that is never indexed;
    # only vla-bound is relaxed there.
    local extra=""
    [ "$f" = common/rfb/Cursor.cxx ] && extra="-fno-sanitize=nonnull-attribute"
    [ "$f" = common/rfb/SMsgReader.cxx ] && extra="-fno-sanitize=vla-bound"
    $CXX -std=c++20 $flags $extra $INC -c "$f" -o "$out/$(basename "$f").o"
  done
}

# 1) The project sources, sanitized and with coverage instrumentation.
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -fsanitize=fuzzer-no-link -O1 -UNDEBUG"
B="$SRC/mayhem/build-fuzz"
compile "$B" "$FUZZ_CFLAGS"
O="$B"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
# EncodeManager::supported() (verbatim, see the file) without EncodeManager.cxx's encoder pipeline.
$CXX -std=c++20 $FUZZ_CFLAGS $INC -c "$H/rfb_stubs.cc" -o "$B/rfb_stubs.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
RFBOBJ="$B/rfb_stubs.o"
for f in $RFBC $RFBCXX; do RFBOBJ="$RFBOBJ $O/$(basename "$f").o"; done
WSOBJ="$O/websocket.c.o $O/websockify.c.o $O/jsonescape.c.o $O/cJSON.c.o $O/kasmpasswd.c.o"

# 2) Harnesses: <name> <compiler> <source> <extra cflags> <objects>
harness() {
  local name="$1" cc="$2" src="$3" extra="$4" objs="$5"
  $cc $FUZZ_CFLAGS $extra $INC -c "$src" -o "$B/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$name.o" $objs "$B/lsan_off.o" $LIBS \
      -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$B/$name.o" $objs "$B/lsan_off.o" $LIBS \
      -o "$SRC/$name-standalone"
}
harness websocket      "$CC"  "$H/fuzz_websocket.c"     ""                "$WSOBJ"
harness websocket-auth "$CC"  "$H/fuzz_websocket.c"     "-DFUZZ_WITH_AUTH" "$WSOBJ"
harness kasmpasswd     "$CC"  "$H/fuzz_kasmpasswd.c"    ""                "$O/kasmpasswd.c.o"
harness turnconfig     "$CXX" "$H/fuzz_turnconfig.cc"   "-std=c++20"      "$O/TurnConfig.cxx.o $O/cJSON.c.o"
harness webrtc-policy  "$CXX" "$H/fuzz_webrtc_policy.cc" "-std=c++20"     "$O/StunServer.cxx.o $O/WebRTCPolicy.cxx.o"
harness rfb-server     "$CXX" "$H/fuzz_rfb_server.cc"   "-std=c++20"      "$RFBOBJ"

# 3) The self test, with normal flags (no sanitizers), run by mayhem/test.sh.
T="$SRC/mayhem/build-test"
compile "$T" "-O1 -g $COVERAGE_FLAGS"
$CXX -std=c++20 -O1 -g $COVERAGE_FLAGS $INC -c "$H/rfb_stubs.cc" -o "$T/rfb_stubs.o"
$CXX -std=c++20 -O1 -g $COVERAGE_FLAGS $INC "$H/selftest.cc" "$T"/*.o $LIBS $COVERAGE_FLAGS \
    -o "$T/selftest"

# 4) Upstream's own correctness tests from tests/ (tests/CMakeLists.txt builds them as plain
# executables against librfb), with the same normal flags, run by mayhem/test.sh:
#   hostport: 22 known-answer cases for rfb::getHostAndPort();
#   conv:     PixelFormat conversion correctness, 64 cases.
# conv also logs through rfb's file/stdio loggers, which nothing above needs.
TRFB="$T/rfb_stubs.o"
for f in $RFBC $RFBCXX; do TRFB="$TRFB $T/$(basename "$f").o"; done
mkdir -p "$T/logger"
for f in common/rfb/Logger_file.cxx common/rfb/Logger_stdio.cxx; do
  $CXX -std=c++20 -O1 -g $COVERAGE_FLAGS $INC -c "$f" -o "$T/logger/$(basename "$f").o"
done
$CXX -std=c++20 -O1 -g $COVERAGE_FLAGS $INC tests/hostport.cxx $TRFB $LIBS $COVERAGE_FLAGS \
    -o "$T/hostport"
$CXX -std=c++20 -O1 -g $COVERAGE_FLAGS $INC tests/conv.cxx $TRFB "$T"/logger/*.o $LIBS $COVERAGE_FLAGS \
    -o "$T/conv"
