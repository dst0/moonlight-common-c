// secure-desktop-stream: protocol hardening regression tests:
//  - fail-closed RTSP encryption (rtspenc:// required) and full stream encryption flags
//  - strict Transport server_port= parsing (range 1024..65535, no trailing garbage)
//  - AI_NUMERICHOST in resolveHostName (no DNS resolution)
//  - key/IV zeroing in LiStopConnection()
#include "Limelight-internal.h"
#include "Rtsp.h"
#include "SdsMic.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int failures;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        failures++; \
    } \
} while (0)

typedef struct _ENC_RTSP_HDR {
    uint32_t typeAndLength;
    uint32_t sequenceNumber;
    uint8_t tag[16];
} ENC_RTSP_HDR;

#define ENC_BIT 0x80000000u

typedef struct _MOCK_RTSP_CFG {
    int listenFd;
    uint16_t port;
    uint32_t featureFlags;
    uint32_t encryptionSupported;
    const char* audioTransport;
    const char* videoTransport;
    const char* controlTransport;
    atomic_bool stop;
    int sawAnnounce;
    int sawPlay;
    int sawPlaintext;
    int sawMicSetup;
    int failVideoSetup;
    int failAnnounce;
} MOCK_RTSP_CFG;

static void writeBe32(uint32_t v, void* out) {
    uint8_t* p = (uint8_t*)out;
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t readBe32(const void* in) {
    const uint8_t* p = (const uint8_t*)in;
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static void buildRtspIv(uint32_t seq, char origin, uint8_t iv[12]) {
    memset(iv, 0, 12);
    iv[0] = (uint8_t)(seq >> 0);
    iv[1] = (uint8_t)(seq >> 8);
    iv[2] = (uint8_t)(seq >> 16);
    iv[3] = (uint8_t)(seq >> 24);
    iv[10] = (uint8_t)origin;
    iv[11] = (uint8_t)'R';
}

static void mockRtspServerThread(void* context) {
    MOCK_RTSP_CFG* cfg = (MOCK_RTSP_CFG*)context;
    PPLT_CRYPTO_CONTEXT encCtx = PltCreateCryptoContext(0);
    PPLT_CRYPTO_CONTEXT decCtx = PltCreateCryptoContext(1);
    uint32_t hostSeq = 0;

    while (!atomic_load(&cfg->stop)) {
        struct pollfd pfd;
        pfd.fd = cfg->listenFd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, 25) <= 0) {
            continue;
        }
        int conn = accept(cfg->listenFd, NULL, NULL);
        if (conn < 0) {
            break;
        }

        uint8_t buf[65536];
        size_t len = 0;
        for (;;) {
            ssize_t n = recv(conn, buf + len, sizeof(buf) - len, 0);
            if (n <= 0) {
                break;
            }
            len += (size_t)n;
            if (len >= sizeof(ENC_RTSP_HDR)) {
                uint32_t tl = readBe32(buf);
                if (tl & ENC_BIT) {
                    uint32_t plen = tl & ~ENC_BIT;
                    if (len >= sizeof(ENC_RTSP_HDR) + plen) {
                        break;
                    }
                } else {
                    cfg->sawPlaintext = 1;
                    break;
                }
            }
        }

        if (len < sizeof(ENC_RTSP_HDR)) {
            close(conn);
            continue;
        }

        uint32_t tl = readBe32(buf);
        if (!(tl & ENC_BIT)) {
            cfg->sawPlaintext = 1;
            close(conn);
            continue;
        }

        uint32_t plen = tl & ~ENC_BIT;
        uint32_t seq = readBe32(buf + 4);
        uint8_t iv[12];
        buildRtspIv(seq, 'C', iv);

        char* plain = malloc(plen + 1);
        int plainLen = (int)plen;
        int decKeyLen = 0;
        const unsigned char* decKey = pltGetActiveAesKey(&decKeyLen);
        if (plain == NULL || decKey == NULL ||
            !PltDecryptMessage(decCtx, ALGORITHM_AES_GCM, 0, 0, seq,
                               (uint8_t*)decKey,
                               decKeyLen,
                               iv, sizeof(iv), buf + 8, 16,
                               buf + sizeof(ENC_RTSP_HDR), (int)plen,
                               (uint8_t*)plain, &plainLen)) {
            free(plain);
            close(conn);
            continue;
        }
        plain[plainLen] = '\0';

        char resp[2048];
        int respLen = 0;
        if (strncmp(plain, "OPTIONS ", 8) == 0) {
            respLen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n");
        } else if (strncmp(plain, "DESCRIBE ", 9) == 0) {
            respLen = snprintf(resp, sizeof(resp),
                               "RTSP/1.0 200 OK\r\nCSeq: 2\r\n\r\n"
                               "sprop-parameter-sets=AAAAAU\r\n"
                               "a=x-ss-general.featureFlags:%u\r\n"
                               "a=x-ss-general.encryptionSupported:%u\r\n"
                               "a=x-ss-general.encryptionRequested:0\r\n",
                               cfg->featureFlags,
                               cfg->encryptionSupported);
        } else if (strncmp(plain, "SETUP streamid=audio", 20) == 0) {
            respLen = snprintf(resp, sizeof(resp),
                               "RTSP/1.0 200 OK\r\nCSeq: 3\r\nSession: ABCDEF;timeout=90\r\nTransport: %s\r\n\r\n",
                               cfg->audioTransport);
        } else if (strncmp(plain, "SETUP streamid=video", 20) == 0) {
            if (cfg->failVideoSetup) {
                respLen = snprintf(resp, sizeof(resp), "RTSP/1.0 500 Internal Server Error\r\nCSeq: 4\r\n\r\n");
            } else {
                respLen = snprintf(resp, sizeof(resp),
                                   "RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: ABCDEF\r\nTransport: %s\r\n\r\n",
                                   cfg->videoTransport);
            }
        } else if (strncmp(plain, "SETUP streamid=control", 22) == 0) {
            respLen = snprintf(resp, sizeof(resp),
                               "RTSP/1.0 200 OK\r\nCSeq: 5\r\nSession: ABCDEF\r\nTransport: %s\r\n\r\n",
                               cfg->controlTransport);
        } else if (strncmp(plain, "SETUP streamid=mic", 18) == 0) {
            cfg->sawMicSetup = 1;
            respLen = snprintf(resp, sizeof(resp),
                               "RTSP/1.0 200 OK\r\nCSeq: 6\r\nSession: ABCDEF\r\n"
                               "Transport: unicast;server_port=48010\r\n"
                               "X-SS-Ping-Payload: 0123456789ABCDEF\r\n\r\n");
        } else if (strncmp(plain, "ANNOUNCE ", 9) == 0) {
            cfg->sawAnnounce = 1;
            if (cfg->failAnnounce) {
                respLen = snprintf(resp, sizeof(resp), "RTSP/1.0 500 Internal Server Error\r\nCSeq: 7\r\n\r\n");
            } else {
                respLen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: 7\r\n\r\n");
            }
        } else if (strncmp(plain, "PLAY ", 5) == 0) {
            cfg->sawPlay = 1;
            respLen = snprintf(resp, sizeof(resp), "RTSP/1.0 200 OK\r\nCSeq: 8\r\n\r\n");
        }
        free(plain);

        if (respLen > 0) {
            uint8_t* pkt = malloc(sizeof(ENC_RTSP_HDR) + (size_t)respLen);
            int encLen = respLen;
            hostSeq++;
            buildRtspIv(hostSeq, 'H', iv);
            writeBe32(ENC_BIT | (uint32_t)respLen, pkt);
            writeBe32(hostSeq, pkt + 4);
            int encKeyLen = 0;
            const unsigned char* encKey = pltGetActiveAesKey(&encKeyLen);
            if (encKey != NULL &&
                PltEncryptMessage(encCtx, ALGORITHM_AES_GCM, 0,
                                  (uint8_t*)encKey,
                                  encKeyLen,
                                  iv, sizeof(iv), pkt + 8, 16,
                                  (uint8_t*)resp, respLen,
                                  pkt + sizeof(ENC_RTSP_HDR), &encLen)) {
                send(conn, pkt, sizeof(ENC_RTSP_HDR) + (size_t)encLen, 0);
            }
            free(pkt);
        }

        close(conn);
        if (cfg->sawPlay) {
            break;
        }
    }

    PltDestroyCryptoContext(encCtx);
    PltDestroyCryptoContext(decCtx);
}

static void initMockServer(MOCK_RTSP_CFG* cfg) {
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    int yes = 1;

    cfg->listenFd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(cfg->listenFd >= 0);
    setsockopt(cfg->listenFd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(cfg->listenFd, (struct sockaddr*)&addr, sizeof(addr)) == 0);
    CHECK(listen(cfg->listenFd, 8) == 0);
    CHECK(getsockname(cfg->listenFd, (struct sockaddr*)&addr, &len) == 0);
    cfg->port = ntohs(addr.sin_port);
}

static void retargetMockServerPort(uint16_t port) {
    struct sockaddr_in* sin = (struct sockaddr_in*)&RemoteAddr;

    memset(&RemoteAddr, 0, sizeof(RemoteAddr));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin->sin_port = htons(port);
    AddrLen = sizeof(struct sockaddr_in);
    RtspPortNumber = port;
}

static void setupTestGlobals(uint16_t port) {
    retargetMockServerPort(port);

    AppVersionQuad[0] = 7;
    AppVersionQuad[1] = 1;
    AppVersionQuad[2] = 431;
    AppVersionQuad[3] = -1;

    AudioPortNumber = 0;
    VideoPortNumber = 0;
    ControlPortNumber = 0;
    MicStreamNegotiated = false;
    MicPortNumber = 0;
    memset(&MicPingPayload, 0, sizeof(MicPingPayload));
    ConnectionInterrupted = false;

    memset(&StreamConfig, 0, sizeof(StreamConfig));
    StreamConfig.width = 1920;
    StreamConfig.height = 1080;
    StreamConfig.fps = 60;
    StreamConfig.bitrate = 20000;
    StreamConfig.packetSize = 1392;
    StreamConfig.streamingRemotely = STREAM_CFG_LOCAL;
    StreamConfig.audioConfiguration = AUDIO_CONFIGURATION_STEREO;
    StreamConfig.supportedVideoFormats = VIDEO_FORMAT_H264;
    StreamConfig.encryptionFlags = ENCFLG_ALL;
    for (int i = 0; i < 16; i++) {
        StreamConfig.remoteInputAesKey[i] = (char)(0x10 + i);
        StreamConfig.remoteInputAesIv[i] = (char)(0x20 + i);
    }
}

static void testFailClosedPlaintextRtsp(void) {
    SERVER_INFORMATION info;
    memset(&info, 0, sizeof(info));
    setupTestGlobals(48010);
    info.address = "127.0.0.1";
    info.serverInfoAppVersion = "7.1.431.-1";
    info.serverCodecModeSupport = SCM_H264;

    info.rtspSessionUrl = NULL;
    CHECK(performRtspHandshake(&info) == -1);

    info.rtspSessionUrl = "rtsp://127.0.0.1:48010";
    CHECK(performRtspHandshake(&info) == -1);

    info.rtspSessionUrl = "http://127.0.0.1:48010/rtspenc://";
    CHECK(performRtspHandshake(&info) == -1);

    // ENet cannot be used with encrypted RTSP
    AppVersionQuad[2] = 400;
    info.rtspSessionUrl = "rtspenc://127.0.0.1:48010";
    CHECK(performRtspHandshake(&info) == -1);

    // Pre-existing dirty negotiated state must be cleared even when the handshake fails early.
    AppVersionQuad[2] = 431;
    AudioPortNumber = 48000;
    VideoPortNumber = 47998;
    ControlPortNumber = 47999;
    NegotiatedVideoFormat = VIDEO_FORMAT_H264;
    HighQualitySurroundEnabled = true;
    AudioPacketDuration = 10;
    SunshineFeatureFlags = LI_FF_SDS_MIC;
    MicStreamNegotiated = true;
    MicPortNumber = 48002;
    info.rtspSessionUrl = "rtsp://127.0.0.1:48010";
    CHECK(performRtspHandshake(&info) == -1);
    CHECK(AudioPortNumber == 0);
    CHECK(VideoPortNumber == 0);
    CHECK(ControlPortNumber == 0);
    CHECK(NegotiatedVideoFormat == 0);
    CHECK(!HighQualitySurroundEnabled);
    CHECK(AudioPacketDuration == 0);
    CHECK(SunshineFeatureFlags == 0);
    CHECK(!MicStreamNegotiated);
    CHECK(MicPortNumber == 0);
}

static void runMockHandshakeEx(uint32_t encryptionSupported, uint32_t featureFlags,
                               const char* audioTransport, const char* videoTransport,
                               const char* controlTransport, int failVideoSetup,
                               int failAnnounce, int resetGlobals, int enableMic,
                               int expectedSuccess, int* outSawMicSetup) {
    MOCK_RTSP_CFG cfg;
    PLT_THREAD thread;
    SERVER_INFORMATION info;
    char url[64];

    memset(&cfg, 0, sizeof(cfg));
    cfg.featureFlags = featureFlags;
    cfg.encryptionSupported = encryptionSupported;
    cfg.audioTransport = audioTransport;
    cfg.videoTransport = videoTransport;
    cfg.controlTransport = controlTransport;
    cfg.failVideoSetup = failVideoSetup;
    cfg.failAnnounce = failAnnounce;
    initMockServer(&cfg);

    if (resetGlobals) {
        setupTestGlobals(cfg.port);
    } else {
        retargetMockServerPort(cfg.port);
    }
    StreamConfig.enableMicrophone = enableMic ? true : false;
    CHECK(PltCreateThread("rtsp-mock", mockRtspServerThread, &cfg, &thread) == 0);

    snprintf(url, sizeof(url), "rtspenc://127.0.0.1:%u", cfg.port);
    memset(&info, 0, sizeof(info));
    info.address = "127.0.0.1";
    info.serverInfoAppVersion = "7.1.431.-1";
    info.serverCodecModeSupport = SCM_H264;
    info.rtspSessionUrl = url;

    if (expectedSuccess) {
        CHECK(performRtspHandshake(&info) == 0);
        CHECK(cfg.sawAnnounce == 1);
        CHECK(cfg.sawPlay == 1);
    } else {
        CHECK(performRtspHandshake(&info) != 0);
        if (!failAnnounce) {
            CHECK(cfg.sawAnnounce == 0);
        }
        CHECK(cfg.sawPlay == 0);
    }
    CHECK(cfg.sawPlaintext == 0);
    if (outSawMicSetup != NULL) {
        *outSawMicSetup = cfg.sawMicSetup;
    }

    atomic_store(&cfg.stop, true);
    PltJoinThread(&thread);
    close(cfg.listenFd);
}

static void runMockHandshake(uint32_t encryptionSupported, const char* audioTransport,
                             const char* videoTransport, const char* controlTransport,
                             int failVideoSetup, int expectedSuccess) {
    runMockHandshakeEx(encryptionSupported, 0, audioTransport, videoTransport,
                       controlTransport, failVideoSetup, 0, 1, 0, expectedSuccess, NULL);
}

static void testFailClosedPartialStreamEncryption(void) {
    CHECK(initializeAudioStream() == 0);
    runMockHandshake(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO, // missing SS_ENC_AUDIO
                     "unicast;server_port=48000",
                     "unicast;server_port=47998",
                     "unicast;server_port=47999",
                     0, 0);
    destroyAudioStream();
}

static void testFullEncryptionAndTransportPorts(void) {
    CHECK(initializeAudioStream() == 0);
    runMockHandshake(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO,
                     "unicast;server_port=80",          // invalid (< 1024) -> falls back to 48000
                     "unicast;server_port=48100abc",    // invalid suffix -> falls back to 47998
                     "unicast;server_port=48123;source=127.0.0.1", // valid -> 48123
                     0, 1);
    CHECK(AudioPortNumber == 48000);
    CHECK(VideoPortNumber == 47998);
    CHECK(ControlPortNumber == 48123);
    destroyAudioStream();
}

static void testBackToBackRtspHandshakes(void) {
    int sawMicSetup = 0;

    // 1. Fail after SETUP streamid=audio (AudioPing started, AudioPortNumber set),
    //    without resetting negotiated globals afterwards.
    CHECK(initializeAudioStream() == 0);
    runMockHandshakeEx(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO, 0,
                       "unicast;server_port=48000",
                       "unicast;server_port=47998",
                       "unicast;server_port=47999",
                       1, 0, 1, 0, 0, NULL);
    CHECK(AudioPortNumber == 0);
    CHECK(VideoPortNumber == 0);
    CHECK(ControlPortNumber == 0);

    // 2. Retry directly WITHOUT setupTestGlobals(), negotiate audio+video+control+mic,
    //    then fail on ANNOUNCE and verify all ports + mic negotiation state roll back.
    runMockHandshakeEx(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO, LI_FF_SDS_MIC,
                       "unicast;server_port=48000",
                       "unicast;server_port=47998",
                       "unicast;server_port=47999",
                       0, 1, 0, 1, 0, &sawMicSetup);
    CHECK(sawMicSetup == 1);
    CHECK(AudioPortNumber == 0);
    CHECK(VideoPortNumber == 0);
    CHECK(ControlPortNumber == 0);
    CHECK(!MicStreamNegotiated);
    CHECK(MicPortNumber == 0);
    CHECK(LiGetHostFeatureFlags() == 0);
    CHECK(NegotiatedVideoFormat == 0);
    CHECK(!HighQualitySurroundEnabled);
    CHECK(AudioPacketDuration == 0);
    CHECK(StreamConfig.packetSize == 1392);

    // 3. Retry directly again WITHOUT setupTestGlobals() and succeed end-to-end.
    runMockHandshakeEx(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO, 0,
                       "unicast;server_port=48000",
                       "unicast;server_port=47998",
                       "unicast;server_port=47999",
                       0, 0, 0, 0, 1, NULL);
    CHECK(AudioPortNumber == 48000);
    CHECK(VideoPortNumber == 47998);
    CHECK(ControlPortNumber == 47999);
    CHECK(StreamConfig.packetSize == 1392 - (int)sizeof(ENC_VIDEO_HEADER));
    CHECK(!MicStreamNegotiated);
    destroyAudioStream();

    // 4. Fourth handshake after full destroyAudioStream() -> initializeAudioStream() cycle.
    CHECK(initializeAudioStream() == 0);
    runMockHandshake(SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO,
                     "unicast;server_port=48000",
                     "unicast;server_port=47998",
                     "unicast;server_port=47999",
                     0, 1);
    destroyAudioStream();
}

static void testResolveHostNameNumericOnly(void) {
    struct sockaddr_storage addr;
    SOCKADDR_LEN addrLen = 0;

    CHECK(resolveHostName("localhost", AF_UNSPEC, 0, &addr, &addrLen) != 0);
    CHECK(resolveHostName("example.invalid", AF_UNSPEC, 0, &addr, &addrLen) != 0);
    CHECK(resolveHostName("127.0.0.1", AF_UNSPEC, 0, &addr, &addrLen) == 0);
    CHECK(addr.ss_family == AF_INET);
}

static void testCnsa2DowngradeRejected(void) {
    MOCK_RTSP_CFG cfg;
    PLT_THREAD thread;
    SERVER_INFORMATION info;
    char url[64];

    CHECK(initializeAudioStream() == 0);
    memset(&cfg, 0, sizeof(cfg));
    // Host omits SS_ENC_AES_256_GCM and SS_ENC_AUDIO_GCM (attempting downgrade to 128-bit / CBC audio)
    cfg.encryptionSupported = SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO;
    cfg.audioTransport = "unicast;server_port=48000";
    cfg.videoTransport = "unicast;server_port=47998";
    cfg.controlTransport = "unicast;server_port=47999";
    initMockServer(&cfg);

    setupTestGlobals(cfg.port);
    for (int i = 0; i < 32; i++) {
        StreamConfig.remoteInputAesKey256[i] = (unsigned char)(0x30 + i);
    }
    StreamConfig.remoteInputAesKeyLength = 32;
    StreamConfig.encryptionFlags = ENCFLG_NONE;
    StreamConfig.requireCnsa2 = true;

    CHECK(PltCreateThread("rtsp-mock-cnsa2-dg", mockRtspServerThread, &cfg, &thread) == 0);

    snprintf(url, sizeof(url), "rtspenc://127.0.0.1:%u", cfg.port);
    memset(&info, 0, sizeof(info));
    info.address = "127.0.0.1";
    info.serverInfoAppVersion = "7.1.431.-1";
    info.serverCodecModeSupport = SCM_H264;
    info.rtspSessionUrl = url;

    CHECK(performRtspHandshake(&info) != 0);
    CHECK(cfg.sawAnnounce == 0);

    atomic_store(&cfg.stop, true);
    PltJoinThread(&thread);
    close(cfg.listenFd);
    destroyAudioStream();
    LiStopConnection();
}

static void testCnsa2FullEncryptionAccepted(void) {
    MOCK_RTSP_CFG cfg;
    PLT_THREAD thread;
    SERVER_INFORMATION info;
    char url[64];

    CHECK(initializeAudioStream() == 0);
    memset(&cfg, 0, sizeof(cfg));
    cfg.encryptionSupported = SS_ENC_CONTROL_V2 | SS_ENC_VIDEO | SS_ENC_AUDIO |
                              SS_ENC_AES_256_GCM | SS_ENC_AUDIO_GCM;
    cfg.audioTransport = "unicast;server_port=48000";
    cfg.videoTransport = "unicast;server_port=47998";
    cfg.controlTransport = "unicast;server_port=47999";
    initMockServer(&cfg);

    setupTestGlobals(cfg.port);
    for (int i = 0; i < 32; i++) {
        StreamConfig.remoteInputAesKey256[i] = (unsigned char)(0x30 + i);
    }
    StreamConfig.remoteInputAesKeyLength = 32;
    StreamConfig.encryptionFlags = ENCFLG_NONE; // omit client flags; requireCnsa2 must enforce video+audio automatically
    StreamConfig.requireCnsa2 = true;

    CHECK(PltCreateThread("rtsp-mock-cnsa2-ok", mockRtspServerThread, &cfg, &thread) == 0);

    snprintf(url, sizeof(url), "rtspenc://127.0.0.1:%u", cfg.port);
    memset(&info, 0, sizeof(info));
    info.address = "127.0.0.1";
    info.serverInfoAppVersion = "7.1.431.-1";
    info.serverCodecModeSupport = SCM_H264;
    info.rtspSessionUrl = url;

    CHECK(performRtspHandshake(&info) == 0);
    CHECK(cfg.sawAnnounce == 1);
    CHECK(cfg.sawPlay == 1);
    CHECK((EncryptionFeaturesEnabled & (SS_ENC_AES_256_GCM | SS_ENC_AUDIO_GCM)) ==
          (SS_ENC_AES_256_GCM | SS_ENC_AUDIO_GCM));

    atomic_store(&cfg.stop, true);
    PltJoinThread(&thread);
    close(cfg.listenFd);
    destroyAudioStream();
    LiStopConnection();
}

static void testAes256GcmRoundTripTamperAndReplay(void) {
    unsigned char key256[32];
    unsigned char iv[12] = { 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 'H', 'C' };
    unsigned char pt[] = "cnsa2-control-video-audio-payload";
    unsigned char ct[sizeof(pt)];
    unsigned char dec[sizeof(pt)];
    unsigned char tag[16];
    int ctLen = 0;
    int decLen = 0;

    for (int i = 0; i < 32; i++) {
        key256[i] = (unsigned char)(0xC0 + i);
    }

    PPLT_CRYPTO_CONTEXT enc = PltCreateCryptoContext(0);
    PPLT_CRYPTO_CONTEXT decCtx = PltCreateCryptoContext(1);
    CHECK(enc != NULL);
    CHECK(decCtx != NULL);

    CHECK(PltEncryptMessage(enc, ALGORITHM_AES_GCM, 0, key256, sizeof(key256),
                            iv, sizeof(iv), tag, sizeof(tag),
                            pt, (int)(sizeof(pt) - 1), ct, &ctLen));
    CHECK(ctLen == (int)(sizeof(pt) - 1));

    // CBC must fail-closed on 32-byte key
    CHECK(!PltEncryptMessage(enc, ALGORITHM_AES_CBC, CIPHER_FLAG_RESET_IV | CIPHER_FLAG_FINISH,
                             key256, sizeof(key256), iv, sizeof(iv), NULL, 0,
                             pt, (int)(sizeof(pt) - 1), ct, &ctLen));

    // Decrypt succeeds on first seq 7
    CHECK(PltDecryptMessage(decCtx, ALGORITHM_AES_GCM, 0, 0, 7,
                            key256, sizeof(key256), iv, sizeof(iv),
                            tag, sizeof(tag), ct, ctLen, dec, &decLen));
    CHECK(decLen == ctLen);
    CHECK(memcmp(dec, pt, (size_t)decLen) == 0);

    // Replay of seq 7 is rejected
    CHECK(!PltDecryptMessage(decCtx, ALGORITHM_AES_GCM, 0, 0, 7,
                             key256, sizeof(key256), iv, sizeof(iv),
                             tag, sizeof(tag), ct, ctLen, dec, &decLen));

    // Tampered tag for seq 8 is rejected
    tag[0] ^= 0x5A;
    CHECK(!PltDecryptMessage(decCtx, ALGORITHM_AES_GCM, 0, 0, 8,
                             key256, sizeof(key256), iv, sizeof(iv),
                             tag, sizeof(tag), ct, ctLen, dec, &decLen));

    PltDestroyCryptoContext(enc);
    PltDestroyCryptoContext(decCtx);
}

static void testAudioGcmMonotonicNonceAndReplayProtection(void) {
    unsigned char key256[32];
    for (int i = 0; i < 32; i++) {
        key256[i] = (unsigned char)(0x50 + i);
    }

    PPLT_CRYPTO_CONTEXT enc = PltCreateCryptoContext(0);
    PPLT_CRYPTO_CONTEXT dec = PltCreateCryptoContext(1);
    CHECK(enc != NULL);
    CHECK(dec != NULL);

    uint64_t counters[6] = { 0ULL, 65536ULL, 65535ULL, 0x80000000ULL, 0xFFFFFFFFULL, 0x100000000ULL + 600ULL };
    unsigned char nonces[6][12];
    unsigned char pkt[6][128];
    int pktLen[6];
    const unsigned char pt[] = "opus-audio-frame-cnsa2";
    const int ptLen = (int)(sizeof(pt) - 1);

    for (int idx = 0; idx < 6; idx++) {
        uint64_t c = counters[idx];
        memset(nonces[idx], 0, 12);
        for (int b = 0; b < 8; b++) {
            nonces[idx][b] = (unsigned char)(c >> (56 - b * 8));
        }
        nonces[idx][10] = (unsigned char)'H';
        nonces[idx][11] = (unsigned char)'A';
        memcpy(pkt[idx], nonces[idx], 8);
        int ctLen = 0;
        CHECK(PltEncryptMessage(enc, ALGORITHM_AES_GCM, 0, key256, sizeof(key256),
                                nonces[idx], 12, pkt[idx] + 8, 16,
                                (unsigned char*)pt, ptLen, pkt[idx] + 24, &ctLen));
        CHECK(ctLen == ptLen);
        pktLen[idx] = 24 + ctLen;
    }

    // Counter 0 and 65536 (same 16-bit RTP seq 0) MUST have distinct 12-byte GCM nonces
    CHECK(memcmp(nonces[0], nonces[1], 12) != 0);

    bool hasCounter = false;
    uint64_t maxCounter = 0;
    unsigned char out[128];
    int outLen = 0;

    // 1. Decrypt counter 0
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[0], pktLen[0], &hasCounter, &maxCounter, out, &outLen));
    CHECK(hasCounter && maxCounter == 0ULL);
    CHECK(outLen == ptLen && memcmp(out, pt, (size_t)ptLen) == 0);

    // 2. Decrypt counter 65536 (> 16-bit wrap)
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[1], pktLen[1], &hasCounter, &maxCounter, out, &outLen));
    CHECK(maxCounter == 65536ULL);

    // 3. Replay of 65536 MUST be rejected
    CHECK(!audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[1], pktLen[1], &hasCounter, &maxCounter, out, &outLen));

    // 4. In-window out-of-order counter 65535 succeeds once, then replay is rejected
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[2], pktLen[2], &hasCounter, &maxCounter, out, &outLen));
    CHECK(!audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[2], pktLen[2], &hasCounter, &maxCounter, out, &outLen));

    // 5. Advance across 32-bit epoch boundary and reject stale counter 0 & 65536
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[3], pktLen[3], &hasCounter, &maxCounter, out, &outLen));
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[4], pktLen[4], &hasCounter, &maxCounter, out, &outLen));
    CHECK(audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[5], pktLen[5], &hasCounter, &maxCounter, out, &outLen));
    CHECK(maxCounter == counters[5]);
    CHECK(!audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[0], pktLen[0], &hasCounter, &maxCounter, out, &outLen));
    CHECK(!audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[1], pktLen[1], &hasCounter, &maxCounter, out, &outLen));

    // 6. Truncated packet rejected
    CHECK(!audioDecryptGcmPacket(dec, key256, sizeof(key256), pkt[5], 24, &hasCounter, &maxCounter, out, &outLen));

    PltDestroyCryptoContext(enc);
    PltDestroyCryptoContext(dec);
}

static void testLiStopConnectionZerosSecrets(void) {
    for (int i = 0; i < 16; i++) {
        StreamConfig.remoteInputAesKey[i] = (char)(0x41 + i);
        StreamConfig.remoteInputAesIv[i] = (char)(0x61 + i);
    }
    for (int i = 0; i < 32; i++) {
        StreamConfig.remoteInputAesKey256[i] = (unsigned char)(0x81 + i);
    }
    StreamConfig.remoteInputAesKeyLength = 32;
    StreamConfig.encryptionFlags = ENCFLG_NONE; // omit client flags; requireCnsa2 must enforce video+audio automatically
    StreamConfig.requireCnsa2 = true;

    LiStopConnection();

    for (int i = 0; i < 16; i++) {
        CHECK(StreamConfig.remoteInputAesKey[i] == 0);
        CHECK(StreamConfig.remoteInputAesIv[i] == 0);
    }
    for (int i = 0; i < 32; i++) {
        CHECK(StreamConfig.remoteInputAesKey256[i] == 0);
    }
    CHECK(StreamConfig.remoteInputAesKeyLength == 0);
    CHECK(StreamConfig.requireCnsa2 == false);
    CHECK(pltGetActiveAesKey(NULL) != NULL);
}

static void testStringifyPortFlagsBounds(void) {
    char buf[64];
    char tiny[8];

    // Fits: exact formatting with the separator between entries
    memset(buf, 'x', sizeof(buf));
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984 | ML_PORT_FLAG_UDP_47998, ", ", buf, (int)sizeof(buf));
    CHECK(strcmp(buf, "TCP 47984, UDP 47998") == 0);

    // A NULL separator behaves like an empty one
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984 | ML_PORT_FLAG_UDP_47998, NULL, buf, (int)sizeof(buf));
    CHECK(strcmp(buf, "TCP 47984UDP 47998") == 0);

    // Truncation: stays NUL-terminated and never writes past the length given
    memset(tiny, 'x', sizeof(tiny));
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984 | ML_PORT_FLAG_UDP_47998, ", ", tiny, 5);
    CHECK(tiny[4] == 0);
    CHECK(strlen(tiny) < 5);
    CHECK(tiny[5] == 'x' && tiny[6] == 'x' && tiny[7] == 'x');

    // Exactly one byte: only the terminator fits
    memset(tiny, 'x', sizeof(tiny));
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984, ", ", tiny, 1);
    CHECK(tiny[0] == 0);
    CHECK(tiny[1] == 'x');

    // Zero or negative length: the buffer must not be touched at all
    memset(tiny, 'x', sizeof(tiny));
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984, ", ", tiny, 0);
    CHECK(tiny[0] == 'x');
    LiStringifyPortFlags(ML_PORT_FLAG_TCP_47984, ", ", tiny, -1);
    CHECK(tiny[0] == 'x');

    // No flags: empty string
    memset(buf, 'x', sizeof(buf));
    LiStringifyPortFlags(0, ", ", buf, (int)sizeof(buf));
    CHECK(buf[0] == 0);
}

int main(void) {
    CHECK(initializePlatform() == 0);

    testFailClosedPlaintextRtsp();
    testFailClosedPartialStreamEncryption();
    testFullEncryptionAndTransportPorts();
    testBackToBackRtspHandshakes();
    testCnsa2DowngradeRejected();
    testCnsa2FullEncryptionAccepted();
    testAes256GcmRoundTripTamperAndReplay();
    testAudioGcmMonotonicNonceAndReplayProtection();
    testResolveHostNameNumericOnly();
    testLiStopConnectionZerosSecrets();
    testStringifyPortFlagsBounds();

    cleanupPlatform();

    if (failures != 0) {
        fprintf(stderr, "sds_hardening_test: %d failure(s)\n", failures);
        return 1;
    }

    printf("sds_hardening_test: all tests passed\n");
    return 0;
}
