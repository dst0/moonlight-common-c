#pragma once

#include <stdint.h>

typedef struct _CONNECTION_FRAME_STATS {
    uint64_t receivedFrameCount;
    uint64_t expectedFrameCount;
} CONNECTION_FRAME_STATS;

static inline void connectionFrameStatsReset(CONNECTION_FRAME_STATS* stats) {
    stats->receivedFrameCount = 0;
    stats->expectedFrameCount = 0;
}

static inline void connectionFrameStatsRecordReceivedFrame(CONNECTION_FRAME_STATS* stats) {
    stats->receivedFrameCount++;
}

static inline int connectionFrameStatsLossPercent(const CONNECTION_FRAME_STATS* stats) {
    if (stats->expectedFrameCount == 0 || stats->receivedFrameCount >= stats->expectedFrameCount) {
        return 0;
    }

    return 100 - (int)((stats->receivedFrameCount * 100) / stats->expectedFrameCount);
}
