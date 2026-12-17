#include "Limelight-internal.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

int AppVersionQuad[4] = {7, 1, 431, -1};
int NegotiatedVideoFormat = VIDEO_FORMAT_H265;
STREAM_CONFIGURATION StreamConfig;
CONNECTION_LISTENER_CALLBACKS ListenerCallbacks;
DECODER_RENDERER_CALLBACKS VideoCallbacks = {.capabilities = CAPABILITY_PULL_RENDERER};

static unsigned int idrRequests;
static unsigned int completeFrames;
static unsigned int transportFrames;
static RTP_VIDEO_QUEUE rtpQueue;
static uint16_t packetNumber;

void LiRequestIdrFrame(void) { idrRequests++; }
bool LiGetCurrentHostDisplayHdrMode(void) { return false; }
bool isReferenceFrameInvalidationEnabled(void) { return false; }
void notifyKeyFrameReceived(void) {}
void connectionDetectedFrameLoss(uint32_t startFrame, uint32_t endFrame) {
    fprintf(stderr, "Unexpected reference loss: %u-%u\n", startFrame, endFrame);
    exit(EXIT_FAILURE);
}
void connectionReceivedCompleteFrame(uint32_t frameIndex, bool frameIsLTR) {
    CHECK(frameIndex != 0 && !frameIsLTR);
    completeFrames++;
}
void connectionRecordCompleteFrameForConnectionStats(void) { transportFrames++; }
void connectionSawFrame(uint32_t frameIndex) { CHECK(frameIndex != 0); }
void connectionSendFrameFecStatus(PSS_FRAME_FEC_STATUS fecStatus) { CHECK(fecStatus != NULL); }

int initializePlatformSockets(void) { return 0; }
void cleanupPlatformSockets(void) {}
void enterLowLatencyMode(void) {}
void exitLowLatencyMode(void) {}

static void feedPacket(uint32_t frameNumber, uint8_t flags, uint8_t fecBlocks,
                       const uint8_t* payload, size_t payloadLength) {
    struct {
        RTP_PACKET rtp;
        uint8_t rtpExtension[4];
        NV_VIDEO_PACKET video;
        uint8_t payload[64];
        RTPV_QUEUE_ENTRY entry;
    } *packet = calloc(1, sizeof(*packet));
    CHECK(packet != NULL && payloadLength <= sizeof(packet->payload));
    memcpy(packet->payload, payload, payloadLength);
    packet->rtp.header = FLAG_EXTENSION;
    packet->rtp.sequenceNumber = ++packetNumber;
    packet->video.frameIndex = LE32(frameNumber);
    packet->video.streamPacketIndex = LE32((uint32_t)packetNumber << 8);
    packet->video.fecInfo = LE32(1u << 22);
    packet->video.flags = flags | FLAG_CONTAINS_PIC_DATA;
    packet->video.multiFecBlocks = fecBlocks;
    int packetLength = (int)(sizeof(packet->rtp) + sizeof(packet->rtpExtension) + sizeof(packet->video) + payloadLength);
    CHECK(RtpvAddPacket(&rtpQueue, &packet->rtp, packetLength, &packet->entry) == RTPF_RET_QUEUED);
}

static void feedFrame(uint32_t frameNumber, bool keyframe, bool split) {
    static const uint8_t idr[] = {
        0x01, 0, 0, 2, 0, 0, 0, 0,
        0, 0, 0, 1, 0x40, 0x01, 0xaa,
        0, 0, 0, 1, 0x42, 0x01, 0xaa,
        0, 0, 0, 1, 0x44, 0x01, 0xaa,
        0, 0, 0, 1, 0x26, 0x01, 0xaa,
    };
    static const uint8_t delta[] = {
        0x01, 0, 0, 1, 0, 0, 0, 0,
        0, 0, 0, 1, 0x02, 0x01, 0xaa,
    };
    static const uint8_t continuation[] = {0xaa};
    if (split) {
        CHECK(keyframe);
        unsigned int previousTransportFrames = transportFrames;
        StreamConfig.packetSize = sizeof(NV_VIDEO_PACKET) + sizeof(idr);
        feedPacket(frameNumber, FLAG_SOF, 0x40, idr, sizeof(idr));
        CHECK(transportFrames == previousTransportFrames);
        feedPacket(frameNumber, FLAG_EOF, 0x50, continuation, sizeof(continuation));
        CHECK(transportFrames == previousTransportFrames + 1);
    }
    else {
        feedPacket(frameNumber, FLAG_SOF | FLAG_EOF, 0,
                   keyframe ? idr : delta, keyframe ? sizeof(idr) : sizeof(delta));
    }
}

static void expectFrame(uint32_t frameNumber, int frameType) {
    VIDEO_FRAME_HANDLE handle;
    PDECODE_UNIT unit;
    CHECK(LiPollNextVideoFrame(&handle, &unit));
    CHECK((uint32_t)unit->frameNumber == frameNumber && unit->frameType == frameType);
    LiCompleteVideoFrame(handle, DR_OK);
    CHECK(LiGetPendingVideoFrames() == 0);
}

int main(void) {
    PltTicksInit();
    StreamConfig.packetSize = 1024;
    initializeVideoDepacketizer(1024);
    RtpvInitializeQueue(&rtpQueue);
    LiSetPullVideoDecoderReady(false);
    for (uint32_t frameNumber = 1; frameNumber <= 60; frameNumber++) {
        feedFrame(frameNumber, frameNumber % 20 == 1, frameNumber == 21);
        CHECK(LiGetPendingVideoFrames() == 0);
    }
    CHECK(idrRequests == 0 && completeFrames == 0 && transportFrames == 60);

    LiSetPullVideoDecoderReady(true);
    LiSetPullVideoDecoderReady(true);
    CHECK(idrRequests == 1);
    feedFrame(61, false, false);
    CHECK(LiGetPendingVideoFrames() == 0);
    feedFrame(62, true, false);
    expectFrame(62, FRAME_TYPE_IDR);
    feedFrame(63, false, false);
    expectFrame(63, FRAME_TYPE_PFRAME);

    feedFrame(64, false, false);
    CHECK(LiGetPendingVideoFrames() == 1);
    LiSetPullVideoDecoderReady(false);
    CHECK(LiGetPendingVideoFrames() == 0);
    feedFrame(65, true, false);
    CHECK(LiGetPendingVideoFrames() == 0);
    LiSetPullVideoDecoderReady(true);
    CHECK(idrRequests == 2);
    feedFrame(66, false, false);
    CHECK(LiGetPendingVideoFrames() == 0);
    feedFrame(67, true, false);
    expectFrame(67, FRAME_TYPE_IDR);
    CHECK(transportFrames == 67 && completeFrames == 4);
    RtpvCleanupQueue(&rtpQueue);
    stopVideoDepacketizer();
    destroyVideoDepacketizer();

    StreamConfig.packetSize = 1024;
    initializeVideoDepacketizer(1024);
    RtpvInitializeQueue(&rtpQueue);
    feedFrame(1, true, false);
    expectFrame(1, FRAME_TYPE_IDR);
    CHECK(idrRequests == 2);
    RtpvCleanupQueue(&rtpQueue);
    stopVideoDepacketizer();
    destroyVideoDepacketizer();
    return EXIT_SUCCESS;
}
