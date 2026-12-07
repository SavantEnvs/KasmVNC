// Fuzz the TURN credential-service client parsers (common/rfb/webrtc/TurnConfig.cxx):
// the HTTP reply from the remote credential service, its JSON body (cJSON), and the
// TURN/HTTPS URL grammars. The first byte selects the entry point; the rest is the text.
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>

#include <rfb/webrtc/TurnConfig.h>

using namespace rfb::turn;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return -1;
    const uint8_t sel = data[0];
    const std::string s(reinterpret_cast<const char *>(data + 1), size - 1);
    switch (sel % 6) {
    case 0: {
        // The full path the server runs on a credential-service reply.
        auto resp = parseHttpResponse(s, 1 << 16);
        if (resp) {
            auto creds = parseCredentialResponse(resp->body, 1700000000);
            if (creds) {
                (void)describeForLog(*creds);
                (void)iceConfigJson({"stun:stun.example.org:3478"}, &*creds, sel & 0x80);
            }
        }
        break;
    }
    case 1: {
        auto creds = parseCredentialResponse(s, 1700000000);
        if (creds) {
            (void)creds->usable();
            (void)describeForLog(*creds);
            (void)iceConfigJson(creds->urls, &*creds, sel & 0x80);
        }
        break;
    }
    case 2: {
        auto u = parseTurnUrl(s);
        (void)u;
        (void)turnServerUrl(s);
        break;
    }
    case 3: {
        auto e = parseHttpsEndpoint(s);
        (void)e;
        break;
    }
    case 4:
        (void)safeRequestId(s);
        (void)wellFormedJwt(s);
        break;
    case 5: {
        auto parts = splitCommaSeparated(s);
        (void)iceConfigJson(parts, nullptr, sel & 0x80);
        (void)jsonEscape(s);
        break;
    }
    }
    return 0;
}
