// Known-answer functional tests for the code the fuzz targets cover. Built by
// mayhem/build.sh with normal flags (no sanitizers) and run by mayhem/test.sh.
// Prints one "PASS <name>" / "FAIL <name>" line per check.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include <network/StunServer.h>
#include <rfb/webrtc/TurnConfig.h>
#include <rfb/webrtc/WebRTCPolicy.h>
#include "websocket.h"
#include "kasmpasswd.h"
#include <rdr/Exception.h>
#include <rdr/MemInStream.h>
#include <rdr/MemOutStream.h>
#include <rfb/Configuration.h>
#include <rfb/SConnection.h>
#include <rfb/encodings.h>

extern "C" {
extern settings_t settings;
int wakeuppipe[2] = {-1, -1};
char *extra_headers = nullptr;
unsigned extra_headers_len = 0;
unsigned char bl_isBlacklisted(const char *) { return 0; }
void bl_addFailure(const char *) {}
ws_ctx_t *do_handshake(int sock, char *const ip);
void free_ws_ctx(ws_ctx_t *ctx);
}

namespace {
// Minimal RFB server connection (as in fuzz_rfb_server.cc): SConnection's handlers, no-op X callbacks.
class TestSConnection : public rfb::SConnection {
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

struct RfbRun {
  std::string out;
  rfb::SConnection::stateEnum state;
  rdr::S32 preferred;
  bool threw;
};

// Feed a client byte stream to a fresh server connection; collect what it sent back.
RfbRun rfbRun(const std::string& client) {
  rdr::MemInStream in(client.data(), client.size());
  rdr::MemOutStream out;
  TestSConnection c;
  c.setStreams(&in, &out);
  bool threw = false;
  try {
    c.initialiseProtocol();
    while (true) c.processMsg();
  } catch (rdr::EndOfStream&) {
  } catch (rdr::Exception&) {
    threw = true;
  }
  return {std::string((const char*)out.data(), out.length()), c.state(), c.getPreferredEncoding(), threw};
}
}  // namespace

static int failures = 0;
static void check(const char *name, bool ok) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) failures++;
}

static std::string handshake(const std::string &req, bool *gotctx) {
    int sv[2];
    socketpair(AF_UNIX, SOCK_STREAM, 0, sv);
    send(sv[1], req.data(), req.size(), 0);
    shutdown(sv[1], SHUT_WR);
    char ip[64] = "127.0.0.1";
    ws_ctx_t *c = do_handshake(sv[0], ip);
    *gotctx = c != nullptr;
    if (c) free_ws_ctx(c);
    shutdown(sv[0], SHUT_RDWR);
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = recv(sv[1], buf, sizeof(buf), 0)) > 0) out.append(buf, n);
    close(sv[0]);
    close(sv[1]);
    return out;
}

int main() {
    // --- websocket handshake (RFC 6455 sample key) ---
    settings.verbose = 0;
    settings.disablebasicauth = 1;
    settings.httpdir = "";
    bool ctx = false;
    std::string r = handshake("GET /websockify HTTP/1.1\r\nHost: a\r\nOrigin: http://a\r\nUpgrade: websocket\r\n"
                              "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                              "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n", &ctx);
    check("ws_upgrade_ctx", ctx);
    check("ws_upgrade_101", r.find("101") != std::string::npos);
    check("ws_upgrade_accept", r.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != std::string::npos);

    // --- BasicAuth against a passwd file ---
    char dir[] = "/tmp/kasmselftest.XXXXXX";
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 2; }
    std::string pwpath = std::string(dir) + "/kasmpasswd";
    kasmpasswd_entry_t e[2] = {};
    strcpy(e[0].user, "alice");
    kasmpasswd_hash("secret", e[0].password);
    e[0].read = e[0].write = e[0].owner = 1;
    strcpy(e[1].user, "bob");
    kasmpasswd_hash("hunter2", e[1].password);
    e[1].read = 1;
    check("passwd_verify_good", kasmpasswd_verify("secret", e[0].password));
    check("passwd_verify_bad", !kasmpasswd_verify("Secret", e[0].password));
    kasmpasswd_t set = {e, 2};
    check("passwd_write", write_kasm_passwd(pwpath.c_str(), &set) >= 0);
    kasmpasswd_t *rd = readkasmpasswd(pwpath.c_str());
    check("passwd_read_num", rd && rd->num == 2);
    check("passwd_read_user0", rd && rd->num == 2 && !strcmp(rd->entries[0].user, "alice") &&
                               rd->entries[0].owner && rd->entries[0].write);
    check("passwd_read_user1", rd && rd->num == 2 && !strcmp(rd->entries[1].user, "bob") &&
                               rd->entries[1].read && !rd->entries[1].write && !rd->entries[1].owner);
    if (rd) { free(rd->entries); free(rd); }

    settings.disablebasicauth = 0;
    settings.passwdfile = strdup(pwpath.c_str());
    // alice:secret
    r = handshake("GET /websockify HTTP/1.1\r\nHost: a\r\nOrigin: http://a\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                  "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n", &ctx);
    check("auth_good_accept", ctx && r.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != std::string::npos);
    // alice:wrong
    r = handshake("GET /websockify HTTP/1.1\r\nHost: a\r\nAuthorization: Basic YWxpY2U6d3Jvbmc=\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                  "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: binary\r\n\r\n", &ctx);
    check("auth_bad_401", !ctx && r.find("401") != std::string::npos);
    r = handshake("GET / HTTP/1.1\r\nHost: a\r\n\r\n", &ctx);
    check("auth_missing_401", !ctx && r.find("WWW-Authenticate: Basic") != std::string::npos);
    unlink(pwpath.c_str());
    rmdir(dir);

    // --- TURN config parsers ---
    using namespace rfb::turn;
    auto t = parseTurnUrl("turns:turn.example.org?transport=tcp");
    check("turn_url_tls", t && t->host == "turn.example.org" && t->port == 5349 &&
                          t->transport == TurnUrl::Transport::Tls);
    t = parseTurnUrl("turn:10.0.0.1:3479");
    check("turn_url_udp", t && t->host == "10.0.0.1" && t->port == 3479 && t->transport == TurnUrl::Transport::Udp);
    check("turn_url_reject", !parseTurnUrl("stun:x.org") && !parseTurnUrl("turn:x.org?transport=sctp"));
    auto h = parseHttpResponse("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", 4096);
    check("http_response", h && h->status == 200 && h->body == "{}");
    auto c = parseCredentialResponse(
        R"({"username":"u1","credential":"p1","urls":["turn:a.example:3478"],"expires_at":1700003600})", 1700000000);
    check("turn_credentials", c && c->username == "u1" && c->credential == "p1" && c->urls.size() == 1 &&
                              c->urls[0] == "turn:a.example:3478" && c->usable());
    check("turn_credentials_reject", !parseCredentialResponse(R"({"username":"u1"})", 1700000000));
    auto sp = splitCommaSeparated("a, b,,c");
    check("split_comma", sp.size() >= 3);

    // --- STUN server setting + WebRTC policy ---
    auto s = network::parseStunServer("stun:stun.example.org:19302");
    check("stun_host_port", s && s->host == "stun.example.org" && s->port == 19302);
    s = network::parseStunServer("[2001:db8::1]");
    check("stun_ipv6", s && s->host == "2001:db8::1" && s->port == 3478);
    check("stun_reject", !network::parseStunServer("turn:x.org") && !network::parseStunServer("[zz]"));
    auto codecs = rfb::webrtcpolicy::splitCodecList("h264,,vp8,av1", 13);
    check("codec_list", codecs.size() == 3 && codecs[0] == "h264" && codecs[1] == "vp8" && codecs[2] == "av1");
    check("backoff", rfb::webrtcpolicy::nextBackoffMs(0) == 5000);

    // --- RFB server: SConnection + SMsgReader over a MemInStream, SecurityTypes None ---
    rfb::Configuration::enableServerParams();
    rfb::Configuration::setParam("SecurityTypes", "None");
    const std::string ver("RFB 003.008\n", 12);
    // Banner, then the security-type list: one type, None (1). The client then asks for type 99,
    // which was not offered: rejected.
    RfbRun rr = rfbRun(ver + "\x63");
    check("rfb_sectypes", rr.out == ver + std::string("\x01\x01", 2) && rr.threw &&
                          rr.state == rfb::SConnection::RFBSTATE_SECURITY_TYPE);
    rr = rfbRun("SSH-2.0-xx\r\n\x01");
    check("rfb_bad_version", rr.threw && rr.state == rfb::SConnection::RFBSTATE_INVALID);
    // Security type None, ClientInit(shared): SecurityResult OK (0), then ServerInit
    // (u16 width, u16 height, 16-byte pixel format, u32 name length + name).
    const std::string init = ver + std::string("\x01\x01", 2);
    rr = rfbRun(init);
    check("rfb_server_init", rr.state == rfb::SConnection::RFBSTATE_NORMAL && !rr.threw &&
                             rr.out.size() >= 14 + 4 + 24 &&
                             rr.out.compare(14, 4, std::string("\0\0\0\0", 4)) == 0);
    // SetEncodings [cursor pseudo-encoding (-239), Tight (7), Raw (0)]: the first supported one wins.
    rr = rfbRun(init + std::string("\x02\x00\x00\x03" "\xff\xff\xff\x11" "\x00\x00\x00\x07" "\x00\x00\x00\x00", 16));
    check("rfb_set_encodings", !rr.threw && rr.preferred == rfb::encodingTight);
    // A message type the server doesn't know closes the connection.
    rr = rfbRun(init + std::string("\xee", 1));
    check("rfb_unknown_msg", rr.threw);

    printf("failures=%d\n", failures);
    return failures ? 1 : 0;
}
