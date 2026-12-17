#pragma once

#include <stdbool.h>
#include <stdint.h>

// Retain backwards compatibility with older USE_MBEDTLS
#if defined(USE_MBEDTLS) && !defined(USE_PSA_CRYPTO)
#define USE_PSA_CRYPTO
#endif

#ifdef USE_PSA_CRYPTO
#include <psa/crypto.h>
#else
// Hide the real OpenSSL definition from other code
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
#endif

#define REPLAY_WINDOW_SIZE 512
#define REPLAY_WINDOW_WORDS (REPLAY_WINDOW_SIZE / 64)

typedef struct _REPLAY_WINDOW {
    bool decryptedAuthedMessage;
    unsigned int lastDecryptedAuthedSeqNum;
    uint64_t replayWindow[REPLAY_WINDOW_WORDS];
} REPLAY_WINDOW, *PREPLAY_WINDOW;

typedef struct _PLT_CRYPTO_CONTEXT {
#ifdef USE_PSA_CRYPTO
    psa_key_id_t key;
    psa_cipher_operation_t cipherOp;
    bool initialized;
    bool cipherOpActive;
#else
    EVP_CIPHER_CTX* ctx;
    bool initialized;
#endif
    unsigned char replayWindowCount;
    REPLAY_WINDOW replayWindows[];
} PLT_CRYPTO_CONTEXT, *PPLT_CRYPTO_CONTEXT;

#define ROUND_TO_PKCS7_PADDED_LEN(x) ((((x) / 16) + 1) * 16)

PPLT_CRYPTO_CONTEXT PltCreateCryptoContext(unsigned char replayWindowCount);
void PltDestroyCryptoContext(PPLT_CRYPTO_CONTEXT ctx);

#define ALGORITHM_AES_CBC 1
#define ALGORITHM_AES_GCM 2

#define CIPHER_FLAG_RESET_IV          0x01
#define CIPHER_FLAG_FINISH            0x02
#define CIPHER_FLAG_PAD_TO_BLOCK_SIZE 0x04
#define CIPHER_FLAG_NO_REPLAY_CHECK   0x08

bool PltEncryptMessage(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags,
                       unsigned char* key, int keyLength,
                       unsigned char* iv, int ivLength,
                       unsigned char* tag, int tagLength,
                       unsigned char* inputData, int inputDataLength,
                       unsigned char* outputData, int* outputDataLength);

// AES-128-GCM encryption with additional authenticated data (AAD). The AAD is
// authenticated but not encrypted. The IV length must stay the same for every
// call on a given context. Used by the secure-desktop-stream microphone stream.
bool PltEncryptMessageAead(PPLT_CRYPTO_CONTEXT ctx,
                           unsigned char* key, int keyLength,
                           unsigned char* iv, int ivLength,
                           const unsigned char* aad, int aadLength,
                           unsigned char* tag, int tagLength,
                           const unsigned char* inputData, int inputDataLength,
                           unsigned char* outputData, int* outputDataLength);

#define SDS_GCM_AAD_VERSION 2
#define SDS_GCM_AAD_LEN 22

// Build canonical 22-byte domain-separated GCM AAD:
// "SDSAAD" (6B) || version (1B) || direction (1B) || channel (1B) || hdrType (1B) ||
// seq (8B big-endian) || wireLen (4B big-endian).
void PltBuildGcmAad(uint8_t direction, uint8_t channel, uint8_t hdrType,
                    uint64_t seq, uint32_t wireLen,
                    uint8_t outAad[SDS_GCM_AAD_LEN]);

typedef enum _PLT_CRYPTO_CHANNEL {
    PLT_CHANNEL_ACTIVE = 0,
    PLT_CHANNEL_CONTROL = 1,
    PLT_CHANNEL_VIDEO = 2,
    PLT_CHANNEL_AUDIO = 3,
    PLT_CHANNEL_MIC = 4,
    PLT_CHANNEL_RTSP = 5
} PLT_CRYPTO_CHANNEL;

#define SDS_CHANNEL_KDF_SALT_LEN 4
#define SDS_CHANNEL_KEY_LEN 32

void PltSecureZeroMemory(void* ptr, size_t len);

bool PltHkdfSha384(const unsigned char* ikm, size_t ikmLen,
                   const unsigned char* salt, size_t saltLen,
                   const unsigned char* info, size_t infoLen,
                   unsigned char* outKey, size_t outLen);

bool PltInitChannelKeyCache(const unsigned char* masterKey, int masterKeyLen,
                            const unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN]);

void PltClearChannelKeyCache(void);

bool PltGetCachedChannelKey(const unsigned char* masterKey, int masterKeyLen,
                            const unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN],
                            PLT_CRYPTO_CHANNEL channel,
                            unsigned char outKey[SDS_CHANNEL_KEY_LEN]);

bool PltDecryptMessage(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags,
                       unsigned char replayWindowIndex,
                       unsigned int sequenceNumber,
                       unsigned char* key, int keyLength,
                       unsigned char* iv, int ivLength,
                       unsigned char* tag, int tagLength,
                       unsigned char* inputData, int inputDataLength,
                       unsigned char* outputData, int* outputDataLength);

bool PltDecryptMessageAead(PPLT_CRYPTO_CONTEXT ctx, int flags,
                           unsigned char replayWindowIndex,
                           unsigned int sequenceNumber,
                           unsigned char* key, int keyLength,
                           unsigned char* iv, int ivLength,
                           const unsigned char* aad, int aadLength,
                           unsigned char* tag, int tagLength,
                           const unsigned char* inputData, int inputDataLength,
                           unsigned char* outputData, int* outputDataLength);

bool PltGenerateRandomData(unsigned char* data, int length);
