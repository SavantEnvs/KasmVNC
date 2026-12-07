// Fuzz the small WebRTC/STUN parsers: the StunServer setting grammar
// (common/network/StunServer.cxx: parseStunServer) and the client-sent capability /
// codec-list payload handling (common/rfb/webrtc/WebRTCPolicy.cxx: splitCodecList,
// CapabilityGate). The first byte selects the entry point.
#include <cstddef>
#include <cstdint>
#include <string>

#include <network/StunServer.h>
#include <rfb/webrtc/WebRTCPolicy.h>

using namespace rfb::webrtcpolicy;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    const uint8_t sel = data[0];
    const char *p = reinterpret_cast<const char *>(data + 1);
    const size_t n = size - 1;
    if (sel & 1) {
        const std::string s(p, n);
        (void)network::usesDefaultStunServers(s);
        auto srv = network::parseStunServer(s);
        if (srv) (void)srv->iceUrl();
    } else {
        auto codecs = splitCodecList(p, n);
        CapabilityGate gate;
        const std::string payload(p, n);
        int64_t now = 2'000'000'000LL;
        for (const auto &c : codecs) {
            if (gate.check(now, c, sel & 2) == CapabilityDecision::Accept)
                gate.accepted(now, c);
            now += (sel & 4) ? 2'000'000'000LL : 1000;
        }
        (void)gate.check(now, payload, sel & 2);
        (void)checkRemoteCandidate(codecs.size(), n, sel & 8);
    }
    return 0;
}
