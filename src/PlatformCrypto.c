#include "Limelight-internal.h"

#ifdef USE_PSA_CRYPTO
#include <psa/crypto.h>
#include <stdlib.h>

#define PSA_INIT_NOT_STARTED 0
#define PSA_INIT_IN_PROGRESS 1
#define PSA_INIT_COMPLETED   2

static atomic_int psaInitState = PSA_INIT_NOT_STARTED;

static bool ensurePsaCryptoInit(void) {
    if (atomic_load_explicit(&psaInitState, memory_order_acquire) == PSA_INIT_COMPLETED) {
        return true;
    }

    for (;;) {
        int expected = PSA_INIT_NOT_STARTED;
        if (atomic_compare_exchange_strong_explicit(&psaInitState, &expected,
                PSA_INIT_IN_PROGRESS, memory_order_acq_rel, memory_order_acquire)) {
            if (psa_crypto_init() == PSA_SUCCESS) {
                atomic_store_explicit(&psaInitState, PSA_INIT_COMPLETED, memory_order_release);
                return true;
            }
            else {
                atomic_store_explicit(&psaInitState, PSA_INIT_NOT_STARTED, memory_order_release);
                return false;
            }
        }
        else if (expected == PSA_INIT_COMPLETED) {
            return true;
        }
        else {
            PltSleepMs(1);
        }
    }
}
#else
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#endif

static int addPkcs7PaddingInPlace(unsigned char* plaintext, int plaintextLen) {
    int paddedLength = ROUND_TO_PKCS7_PADDED_LEN(plaintextLen);
    unsigned char paddingByte = (unsigned char)(16 - (plaintextLen % 16));

    memset(&plaintext[plaintextLen], paddingByte, paddedLength - plaintextLen);

    return paddedLength;
}

// When CIPHER_FLAG_PAD_TO_BLOCK_SIZE is used, inputData buffer must be allocated such that
// the buffer length is at least ROUND_TO_PKCS7_PADDED_LEN(inputDataLength) and inputData
// buffer may be modified! If CIPHER_FLAG_PAD_TO_BLOCK_SIZE is used, it must be passed to
// all invocations of PltEncryptMessage() on the same crypto context (mixing padded and
// non-padded encryption is not allowed).
//
// CIPHER_FLAG_PAD_TO_BLOCK_SIZE and CIPHER_FLAG_FINISH may not be used on the same context.
//
// When CIPHER_FLAG_FINISH is used with CBC encryption, the output buffer size must be at
// least ROUND_TO_PKCS7_PADDED_LEN(inputDataLength).
//
// For GCM, the IV can change from message to message without CIPHER_FLAG_RESET_IV.
// CIPHER_FLAG_RESET_IV is only required for GCM when the IV length changes.
//
// Changing the key between encrypt/decrypt calls on a single context is not supported.
// Using the same crypto context for both encryption and decryption is not supported.
bool PltEncryptMessage(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags,
                       unsigned char* key, int keyLength,
                       unsigned char* iv, int ivLength,
                       unsigned char* tag, int tagLength,
                       unsigned char* inputData, int inputDataLength,
                       unsigned char* outputData, int* outputDataLength) {
#ifdef USE_PSA_CRYPTO
    if (algorithm == ALGORITHM_AES_GCM) {
        if (keyLength != 16 && keyLength != 32) {
            return false;
        }
        LC_ASSERT(tag != NULL);
        LC_ASSERT(tagLength > 0);

        if (!ctx->initialized) {
            if (!ensurePsaCryptoInit()) {
                return false;
            }

            psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
            psa_set_key_bits(&attributes, keyLength * 8);
            psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
            psa_set_key_algorithm(&attributes, PSA_ALG_GCM);

            if (psa_import_key(&attributes, key, keyLength, &ctx->key) != PSA_SUCCESS) {
                psa_reset_key_attributes(&attributes);
                return false;
            }

            psa_reset_key_attributes(&attributes);
            ctx->initialized = true;
        }

        psa_aead_operation_t aeadOp = PSA_AEAD_OPERATION_INIT;
        if (psa_aead_encrypt_setup(&aeadOp, ctx->key, PSA_ALG_GCM) != PSA_SUCCESS) {
            return false;
        }

        if (psa_aead_set_lengths(&aeadOp, 0, inputDataLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        if (psa_aead_set_nonce(&aeadOp, iv, ivLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        size_t outLen = 0;
        if (psa_aead_update(&aeadOp, inputData, inputDataLength, outputData, inputDataLength, &outLen) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        size_t finishLen = 0;
        size_t tagOutLen = 0;
        if (psa_aead_finish(&aeadOp, outputData + outLen, inputDataLength - outLen, &finishLen, tag, tagLength, &tagOutLen) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        LC_ASSERT(tagOutLen == (size_t)tagLength);
        *outputDataLength = (int)(outLen + finishLen);
        return true;
    }
    else if (algorithm == ALGORITHM_AES_CBC) {
        if (keyLength != 16) {
            return false;
        }
        psa_algorithm_t alg = (flags & CIPHER_FLAG_PAD_TO_BLOCK_SIZE) ? PSA_ALG_CBC_NO_PADDING : PSA_ALG_CBC_PKCS7;

        LC_ASSERT(tag == NULL);
        LC_ASSERT(tagLength == 0);

        if (!ctx->initialized) {
            if (!ensurePsaCryptoInit()) {
                return false;
            }

            psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
            psa_set_key_bits(&attributes, keyLength * 8);
            psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
            psa_set_key_algorithm(&attributes, alg);

            if (psa_import_key(&attributes, key, keyLength, &ctx->key) != PSA_SUCCESS) {
                psa_reset_key_attributes(&attributes);
                return false;
            }

            psa_reset_key_attributes(&attributes);
            ctx->initialized = true;
        }

        if (!ctx->cipherOpActive || (flags & CIPHER_FLAG_RESET_IV)) {
            if (ctx->cipherOpActive) {
                psa_cipher_abort(&ctx->cipherOp);
                ctx->cipherOpActive = false;
            }

            if (psa_cipher_encrypt_setup(&ctx->cipherOp, ctx->key, alg) != PSA_SUCCESS) {
                return false;
            }

            if (psa_cipher_set_iv(&ctx->cipherOp, iv, ivLength) != PSA_SUCCESS) {
                psa_cipher_abort(&ctx->cipherOp);
                return false;
            }

            ctx->cipherOpActive = true;
        }

        if (flags & CIPHER_FLAG_PAD_TO_BLOCK_SIZE) {
            inputDataLength = addPkcs7PaddingInPlace(inputData, inputDataLength);
        }

        // NB: We do not use ROUND_TO_PKCS7_PADDED_LEN() here because outputData size is
        // only guaranteed to be padded to PKCS7 length when CIPHER_FLAG_FINISH is used.
        size_t outLen = 0;
        if (psa_cipher_update(&ctx->cipherOp, inputData, inputDataLength, outputData, inputDataLength, &outLen) != PSA_SUCCESS) {
            psa_cipher_abort(&ctx->cipherOp);
            ctx->cipherOpActive = false;
            return false;
        }

        if (flags & CIPHER_FLAG_FINISH) {
            size_t finishLength = 0;

            if (psa_cipher_finish(&ctx->cipherOp, outputData + outLen, ROUND_TO_PKCS7_PADDED_LEN(inputDataLength) - outLen, &finishLength) != PSA_SUCCESS) {
                psa_cipher_abort(&ctx->cipherOp);
                ctx->cipherOpActive = false;
                return false;
            }

            ctx->cipherOpActive = false;
            outLen += finishLength;
        }

        *outputDataLength = (int)outLen;
        return true;
    }
    else {
        LC_ASSERT(false);
        return false;
    }
#else
    if (keyLength != 16 && keyLength != 32) {
        return false;
    }

    if (algorithm == ALGORITHM_AES_GCM) {
        LC_ASSERT(tag != NULL);
        LC_ASSERT(tagLength > 0);

        if (!ctx->initialized || (flags & CIPHER_FLAG_RESET_IV)) {
            const EVP_CIPHER* cipher = (keyLength == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
            // Perform a full initialization. This codepath also allows
            // us to change the IV length if required.
            if (EVP_EncryptInit_ex(ctx->ctx, cipher, NULL, NULL, NULL) != 1) {
                return false;
            }

            if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_IVLEN, ivLength, NULL) != 1) {
                return false;
            }

            if (EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, key, iv) != 1) {
                return false;
            }

            ctx->initialized = true;
        }
        else {
            // Calling with cipher == NULL results in a parameter change
            // without requiring a reallocation of the internal cipher ctx.
            if (EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, NULL, iv) != 1) {
                return false;
            }
        }
    }
    else if (algorithm == ALGORITHM_AES_CBC) {
        if (keyLength != 16) {
            return false;
        }
        LC_ASSERT(tag == NULL);
        LC_ASSERT(tagLength == 0);

        if (!ctx->initialized) {
            // Perform a full initialization
            if (EVP_EncryptInit_ex(ctx->ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1) {
                return false;
            }

            ctx->initialized = true;
        }
        else if (flags & CIPHER_FLAG_RESET_IV) {
            // Calling with cipher == NULL results in a parameter change
            // without requiring a reallocation of the internal cipher ctx.
            if (EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, NULL, iv) != 1) {
                return false;
            }
        }

        if (flags & CIPHER_FLAG_PAD_TO_BLOCK_SIZE) {
            inputDataLength = addPkcs7PaddingInPlace(inputData, inputDataLength);
        }
    }
    else {
        LC_ASSERT(false);
        return false;
    }

    if (EVP_EncryptUpdate(ctx->ctx, outputData, outputDataLength, inputData, inputDataLength) != 1) {
        return false;
    }

    if (algorithm == ALGORITHM_AES_GCM) {
        int len;

        // GCM encryption won't ever fill ciphertext here but we have to call it anyway
        if (EVP_EncryptFinal_ex(ctx->ctx, outputData, &len) != 1) {
            return false;
        }
        LC_ASSERT(len == 0);

        if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_GET_TAG, tagLength, tag) != 1) {
            return false;
        }
    }
    else if (flags & CIPHER_FLAG_FINISH) {
        int len;

        if (EVP_EncryptFinal_ex(ctx->ctx, &outputData[*outputDataLength], &len) != 1) {
            return false;
        }

        *outputDataLength += len;
    }

    return true;
#endif
}

static bool isReplayedMessage(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags, unsigned char replayWindowIndex, unsigned int sequenceNumber) {
    if (algorithm == ALGORITHM_AES_CBC || (flags & CIPHER_FLAG_NO_REPLAY_CHECK)) {
        return false;
    }

    if (replayWindowIndex >= ctx->replayWindowCount) {
        LC_ASSERT(false);
        return true;
    }

    PREPLAY_WINDOW window = &ctx->replayWindows[replayWindowIndex];
    if (!window->decryptedAuthedMessage) {
        return false;
    }

    uint32_t diff = sequenceNumber - window->lastDecryptedAuthedSeqNum;
    if (diff > 0 && diff < 0x80000000) {
        // Newer sequence number
        return false;
    }

    if (diff == 0) {
        // Duplicate of highest received sequence number
        return true;
    }

    // Packet is older than lastDecryptedAuthedSeqNum
    uint32_t offset = window->lastDecryptedAuthedSeqNum - sequenceNumber;
    if (offset >= REPLAY_WINDOW_SIZE) {
        return true;
    }

    int wordIndex = (int)(offset / 64);
    int bitIndex = (int)(offset % 64);
    return (window->replayWindow[wordIndex] & ((uint64_t)1 << bitIndex)) != 0;
}

static void shiftReplayWindow(PREPLAY_WINDOW window, uint32_t shift) {
    if (shift >= REPLAY_WINDOW_SIZE) {
        memset(window->replayWindow, 0, sizeof(window->replayWindow));
        window->replayWindow[0] = 1;
        return;
    }

    int wordShift = (int)(shift / 64);
    int bitShift = (int)(shift % 64);

    for (int i = REPLAY_WINDOW_WORDS - 1; i >= 0; i--) {
        uint64_t val = 0;
        if (i >= wordShift) {
            val = window->replayWindow[i - wordShift] << bitShift;
            if (bitShift > 0 && i > wordShift) {
                val |= window->replayWindow[i - wordShift - 1] >> (64 - bitShift);
            }
        }
        window->replayWindow[i] = val;
    }

    window->replayWindow[0] |= 1;
}

static void recordSuccessfulAuthenticatedDecryption(PPLT_CRYPTO_CONTEXT ctx, int flags, unsigned char replayWindowIndex, unsigned int sequenceNumber) {
    if (flags & CIPHER_FLAG_NO_REPLAY_CHECK) {
        return;
    }

    if (replayWindowIndex >= ctx->replayWindowCount) {
        LC_ASSERT(false);
        return;
    }

    PREPLAY_WINDOW window = &ctx->replayWindows[replayWindowIndex];
    if (!window->decryptedAuthedMessage) {
        window->decryptedAuthedMessage = true;
        window->lastDecryptedAuthedSeqNum = sequenceNumber;
        memset(window->replayWindow, 0, sizeof(window->replayWindow));
        window->replayWindow[0] = 1;
        return;
    }

    uint32_t diff = sequenceNumber - window->lastDecryptedAuthedSeqNum;
    if (diff > 0 && diff < 0x80000000) {
        shiftReplayWindow(window, diff);
        window->lastDecryptedAuthedSeqNum = sequenceNumber;
    }
    else if (diff >= 0x80000000) {
        uint32_t offset = window->lastDecryptedAuthedSeqNum - sequenceNumber;
        LC_ASSERT(offset < REPLAY_WINDOW_SIZE);
        int wordIndex = (int)(offset / 64);
        int bitIndex = (int)(offset % 64);
        window->replayWindow[wordIndex] |= ((uint64_t)1 << bitIndex);
    }
}

// When CBC is used, outputData buffer must be allocated such that the buffer length is
// at least ROUND_TO_PKCS7_PADDED_LEN(inputDataLength) to allow room for PKCS7 padding.
//
// For GCM, the IV can change from message to message without CIPHER_FLAG_RESET_IV.
// CIPHER_FLAG_RESET_IV is only required for GCM when the IV length changes.
//
// Changing the key between encrypt/decrypt calls on a single context is not supported.
// Using the same crypto context for both encryption and decryption is not supported.
void PltBuildGcmAad(uint8_t direction, uint8_t channel, uint8_t hdrType,
                    uint64_t seq, uint32_t wireLen,
                    uint8_t outAad[SDS_GCM_AAD_LEN]) {
    if (outAad == NULL) {
        return;
    }
    outAad[0] = (uint8_t)'S';
    outAad[1] = (uint8_t)'D';
    outAad[2] = (uint8_t)'S';
    outAad[3] = (uint8_t)'A';
    outAad[4] = (uint8_t)'A';
    outAad[5] = (uint8_t)'D';
    outAad[6] = SDS_GCM_AAD_VERSION;
    outAad[7] = direction;
    outAad[8] = channel;
    outAad[9] = hdrType;
    for (int i = 0; i < 8; i++) {
        outAad[10 + i] = (uint8_t)(seq >> (56 - (i * 8)));
    }
    outAad[18] = (uint8_t)(wireLen >> 24);
    outAad[19] = (uint8_t)(wireLen >> 16);
    outAad[20] = (uint8_t)(wireLen >> 8);
    outAad[21] = (uint8_t)(wireLen >> 0);
}

static bool pltDecryptMessageInternal(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags,
                                      unsigned char replayWindowIndex,
                                      unsigned int sequenceNumber,
                                      unsigned char* key, int keyLength,
                                      unsigned char* iv, int ivLength,
                                      const unsigned char* aad, int aadLength,
                                      unsigned char* tag, int tagLength,
                                      const unsigned char* inputData, int inputDataLength,
                                      unsigned char* outputData, int* outputDataLength) {
    if (ctx == NULL || key == NULL || iv == NULL || ivLength <= 0 ||
            aadLength < 0 || (aadLength > 0 && aad == NULL) ||
            inputDataLength < 0 || (inputDataLength > 0 && inputData == NULL) ||
            outputData == NULL || outputDataLength == NULL) {
        return false;
    }
    if (isReplayedMessage(ctx, algorithm, flags, replayWindowIndex, sequenceNumber)) {
        return false;
    }

#ifdef USE_PSA_CRYPTO
    if (algorithm == ALGORITHM_AES_GCM) {
        if (keyLength != 16 && keyLength != 32) {
            return false;
        }
        LC_ASSERT(tag != NULL);
        LC_ASSERT(tagLength > 0);

        if (!ctx->initialized) {
            if (!ensurePsaCryptoInit()) {
                return false;
            }

            psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
            psa_set_key_bits(&attributes, keyLength * 8);
            psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DECRYPT);
            psa_set_key_algorithm(&attributes, PSA_ALG_GCM);

            if (psa_import_key(&attributes, key, keyLength, &ctx->key) != PSA_SUCCESS) {
                psa_reset_key_attributes(&attributes);
                return false;
            }

            psa_reset_key_attributes(&attributes);
            ctx->initialized = true;
        }

        psa_aead_operation_t aeadOp = PSA_AEAD_OPERATION_INIT;
        if (psa_aead_decrypt_setup(&aeadOp, ctx->key, PSA_ALG_GCM) != PSA_SUCCESS) {
            return false;
        }

        if (psa_aead_set_lengths(&aeadOp, (size_t)aadLength, (size_t)inputDataLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        if (psa_aead_set_nonce(&aeadOp, iv, ivLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        if (aadLength > 0 && psa_aead_update_ad(&aeadOp, aad, (size_t)aadLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        size_t outLen = 0;
        if (inputDataLength > 0 && psa_aead_update(&aeadOp, inputData, inputDataLength, outputData, inputDataLength, &outLen) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        size_t verifyLen = 0;
        if (psa_aead_verify(&aeadOp, outputData + outLen, inputDataLength - outLen, &verifyLen, tag, tagLength) != PSA_SUCCESS) {
            psa_aead_abort(&aeadOp);
            return false;
        }

        recordSuccessfulAuthenticatedDecryption(ctx, flags, replayWindowIndex, sequenceNumber);
        *outputDataLength = (int)(outLen + verifyLen);
        return true;
    }
    else if (algorithm == ALGORITHM_AES_CBC) {
        if (keyLength != 16) {
            return false;
        }
        LC_ASSERT(tag == NULL);
        LC_ASSERT(tagLength == 0);

        if (!ctx->initialized) {
            if (!ensurePsaCryptoInit()) {
                return false;
            }

            psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
            psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
            psa_set_key_bits(&attributes, keyLength * 8);
            psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DECRYPT);
            psa_set_key_algorithm(&attributes, PSA_ALG_CBC_PKCS7);

            if (psa_import_key(&attributes, key, keyLength, &ctx->key) != PSA_SUCCESS) {
                psa_reset_key_attributes(&attributes);
                return false;
            }

            psa_reset_key_attributes(&attributes);
            ctx->initialized = true;
        }

        if (!ctx->cipherOpActive || (flags & CIPHER_FLAG_RESET_IV)) {
            if (ctx->cipherOpActive) {
                psa_cipher_abort(&ctx->cipherOp);
                ctx->cipherOpActive = false;
            }

            if (psa_cipher_decrypt_setup(&ctx->cipherOp, ctx->key, PSA_ALG_CBC_PKCS7) != PSA_SUCCESS) {
                return false;
            }

            if (psa_cipher_set_iv(&ctx->cipherOp, iv, ivLength) != PSA_SUCCESS) {
                psa_cipher_abort(&ctx->cipherOp);
                return false;
            }

            ctx->cipherOpActive = true;
        }

        size_t outBufferSize = ROUND_TO_PKCS7_PADDED_LEN(inputDataLength);
        size_t outLen = 0;
        if (psa_cipher_update(&ctx->cipherOp, inputData, inputDataLength, outputData, outBufferSize, &outLen) != PSA_SUCCESS) {
            psa_cipher_abort(&ctx->cipherOp);
            ctx->cipherOpActive = false;
            return false;
        }

        if (flags & CIPHER_FLAG_FINISH) {
            size_t finishLength = 0;

            if (psa_cipher_finish(&ctx->cipherOp, outputData + outLen, outBufferSize - outLen, &finishLength) != PSA_SUCCESS) {
                psa_cipher_abort(&ctx->cipherOp);
                ctx->cipherOpActive = false;
                return false;
            }

            ctx->cipherOpActive = false;
            outLen += finishLength;
        }

        *outputDataLength = (int)outLen;
        return true;
    }
    else {
        LC_ASSERT(false);
        return false;
    }
#else
    if (keyLength != 16 && keyLength != 32) {
        return false;
    }

    if (algorithm == ALGORITHM_AES_GCM) {
        LC_ASSERT(tag != NULL);
        LC_ASSERT(tagLength > 0);

        if (!ctx->initialized || (flags & CIPHER_FLAG_RESET_IV)) {
            const EVP_CIPHER* cipher = (keyLength == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
            // Perform a full initialization. This codepath also allows
            // us to change the IV length if required.
            if (EVP_DecryptInit_ex(ctx->ctx, cipher, NULL, NULL, NULL) != 1) {
                return false;
            }

            if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_IVLEN, ivLength, NULL) != 1) {
                return false;
            }

            if (EVP_DecryptInit_ex(ctx->ctx, NULL, NULL, key, iv) != 1) {
                return false;
            }

            ctx->initialized = true;
        }
        else {
            // Calling with cipher == NULL results in a parameter change
            // without requiring a reallocation of the internal cipher ctx.
            if (EVP_DecryptInit_ex(ctx->ctx, NULL, NULL, NULL, iv) != 1) {
                return false;
            }
        }
    }
    else if (algorithm == ALGORITHM_AES_CBC) {
        if (keyLength != 16) {
            return false;
        }
        LC_ASSERT(tag == NULL);
        LC_ASSERT(tagLength == 0);

        if (!ctx->initialized) {
            // Perform a full initialization
            if (EVP_DecryptInit_ex(ctx->ctx, EVP_aes_128_cbc(), NULL, key, iv) != 1) {
                return false;
            }

            ctx->initialized = true;
        }
        else if (flags & CIPHER_FLAG_RESET_IV) {
            // Calling with cipher == NULL results in a parameter change
            // without requiring a reallocation of the internal cipher ctx.
            if (EVP_DecryptInit_ex(ctx->ctx, NULL, NULL, NULL, iv) != 1) {
                return false;
            }
        }
    }
    else {
        LC_ASSERT(false);
        return false;
    }

    if (aadLength > 0) {
        int aadOutLen = 0;
        if (EVP_DecryptUpdate(ctx->ctx, NULL, &aadOutLen, aad, aadLength) != 1) {
            return false;
        }
    }

    *outputDataLength = 0;
    if (inputDataLength > 0 && EVP_DecryptUpdate(ctx->ctx, outputData, outputDataLength, inputData, inputDataLength) != 1) {
        return false;
    }

    if (algorithm == ALGORITHM_AES_GCM) {
        int len;

        // Set the GCM tag before calling EVP_DecryptFinal_ex()
        if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_TAG, tagLength, tag) != 1) {
            return false;
        }

        // GCM will never have additional plaintext here, but we need to call it to
        // ensure that the GCM authentication tag is correct for this data.
        if (EVP_DecryptFinal_ex(ctx->ctx, outputData, &len) != 1) {
            return false;
        }
        LC_ASSERT(len == 0);

        recordSuccessfulAuthenticatedDecryption(ctx, flags, replayWindowIndex, sequenceNumber);
    }
    else if (flags & CIPHER_FLAG_FINISH) {
        int len;

        if (EVP_DecryptFinal_ex(ctx->ctx, &outputData[*outputDataLength], &len) != 1) {
            return false;
        }

        *outputDataLength += len;
    }

    return true;
#endif
}

bool PltDecryptMessage(PPLT_CRYPTO_CONTEXT ctx, int algorithm, int flags,
                       unsigned char replayWindowIndex,
                       unsigned int sequenceNumber,
                       unsigned char* key, int keyLength,
                       unsigned char* iv, int ivLength,
                       unsigned char* tag, int tagLength,
                       unsigned char* inputData, int inputDataLength,
                       unsigned char* outputData, int* outputDataLength) {
    return pltDecryptMessageInternal(ctx, algorithm, flags, replayWindowIndex, sequenceNumber,
                                     key, keyLength, iv, ivLength, NULL, 0, tag, tagLength,
                                     inputData, inputDataLength, outputData, outputDataLength);
}

bool PltDecryptMessageAead(PPLT_CRYPTO_CONTEXT ctx, int flags,
                           unsigned char replayWindowIndex,
                           unsigned int sequenceNumber,
                           unsigned char* key, int keyLength,
                           unsigned char* iv, int ivLength,
                           const unsigned char* aad, int aadLength,
                           unsigned char* tag, int tagLength,
                           const unsigned char* inputData, int inputDataLength,
                           unsigned char* outputData, int* outputDataLength) {
    return pltDecryptMessageInternal(ctx, ALGORITHM_AES_GCM, flags, replayWindowIndex, sequenceNumber,
                                     key, keyLength, iv, ivLength, aad, aadLength, tag, tagLength,
                                     inputData, inputDataLength, outputData, outputDataLength);
}

bool PltEncryptMessageAead(PPLT_CRYPTO_CONTEXT ctx,
                           unsigned char* key, int keyLength,
                           unsigned char* iv, int ivLength,
                           const unsigned char* aad, int aadLength,
                           unsigned char* tag, int tagLength,
                           const unsigned char* inputData, int inputDataLength,
                           unsigned char* outputData, int* outputDataLength) {
    if (ctx == NULL || key == NULL || (keyLength != 16 && keyLength != 32) ||
            iv == NULL || ivLength <= 0 || tag == NULL || tagLength <= 0 ||
            aadLength < 0 || (aadLength > 0 && aad == NULL) ||
            inputDataLength < 0 || (inputDataLength > 0 && inputData == NULL) ||
            outputData == NULL || outputDataLength == NULL) {
        return false;
    }

#ifdef USE_PSA_CRYPTO
    if (!ctx->initialized) {
        if (!ensurePsaCryptoInit()) {
            return false;
        }

        psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
        psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
        psa_set_key_bits(&attributes, keyLength * 8);
        psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT);
        psa_set_key_algorithm(&attributes, PSA_ALG_GCM);

        if (psa_import_key(&attributes, key, keyLength, &ctx->key) != PSA_SUCCESS) {
            psa_reset_key_attributes(&attributes);
            return false;
        }

        psa_reset_key_attributes(&attributes);
        ctx->initialized = true;
    }

    psa_aead_operation_t aeadOp = PSA_AEAD_OPERATION_INIT;
    if (psa_aead_encrypt_setup(&aeadOp, ctx->key, PSA_ALG_GCM) != PSA_SUCCESS) {
        return false;
    }

    if (psa_aead_set_lengths(&aeadOp, aadLength, inputDataLength) != PSA_SUCCESS ||
            psa_aead_set_nonce(&aeadOp, iv, ivLength) != PSA_SUCCESS ||
            (aadLength > 0 && psa_aead_update_ad(&aeadOp, aad, aadLength) != PSA_SUCCESS)) {
        psa_aead_abort(&aeadOp);
        return false;
    }

    size_t outLen = 0;
    if (inputDataLength > 0 &&
            psa_aead_update(&aeadOp, inputData, inputDataLength, outputData, inputDataLength, &outLen) != PSA_SUCCESS) {
        psa_aead_abort(&aeadOp);
        return false;
    }

    size_t finishLen = 0;
    size_t tagOutLen = 0;
    if (psa_aead_finish(&aeadOp, outputData + outLen, inputDataLength - outLen, &finishLen, tag, tagLength, &tagOutLen) != PSA_SUCCESS) {
        psa_aead_abort(&aeadOp);
        return false;
    }

    if (tagOutLen != (size_t)tagLength) {
        return false;
    }

    *outputDataLength = (int)(outLen + finishLen);
    return true;
#else
    int len;

    if (keyLength != 16 && keyLength != 32) {
        return false;
    }

    if (!ctx->initialized) {
        const EVP_CIPHER* cipher = (keyLength == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
        if (EVP_EncryptInit_ex(ctx->ctx, cipher, NULL, NULL, NULL) != 1 ||
                EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_SET_IVLEN, ivLength, NULL) != 1 ||
                EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, key, iv) != 1) {
            return false;
        }

        ctx->initialized = true;
    }
    else if (EVP_EncryptInit_ex(ctx->ctx, NULL, NULL, NULL, iv) != 1) {
        // Calling with cipher == NULL changes only the IV without reallocating the context
        return false;
    }

    if (aadLength > 0 && EVP_EncryptUpdate(ctx->ctx, NULL, &len, aad, aadLength) != 1) {
        return false;
    }

    *outputDataLength = 0;
    if (inputDataLength > 0 && EVP_EncryptUpdate(ctx->ctx, outputData, outputDataLength, inputData, inputDataLength) != 1) {
        return false;
    }

    // GCM encryption won't ever fill ciphertext here but we have to call it anyway
    if (EVP_EncryptFinal_ex(ctx->ctx, outputData + *outputDataLength, &len) != 1) {
        return false;
    }
    *outputDataLength += len;

    if (EVP_CIPHER_CTX_ctrl(ctx->ctx, EVP_CTRL_GCM_GET_TAG, tagLength, tag) != 1) {
        return false;
    }

    return true;
#endif
}

PPLT_CRYPTO_CONTEXT PltCreateCryptoContext(unsigned char replayWindowCount) {
    PPLT_CRYPTO_CONTEXT ctx = calloc(1, sizeof(*ctx) + (replayWindowCount * sizeof(REPLAY_WINDOW)));
    if (!ctx) {
        return NULL;
    }

    ctx->replayWindowCount = replayWindowCount;

#ifdef USE_PSA_CRYPTO
    ctx->key = PSA_KEY_ID_NULL;
    ctx->cipherOp = psa_cipher_operation_init();
    ctx->cipherOpActive = false;
#else
    ctx->ctx = EVP_CIPHER_CTX_new();
    if (!ctx->ctx) {
        free(ctx);
        return NULL;
    }
#endif

    return ctx;
}

void PltDestroyCryptoContext(PPLT_CRYPTO_CONTEXT ctx) {
    if (!ctx) {
        return;
    }

#ifdef USE_PSA_CRYPTO
    if (ctx->cipherOpActive) {
        psa_cipher_abort(&ctx->cipherOp);
    }

    if (ctx->initialized) {
        psa_destroy_key(ctx->key);
    }
#else
    EVP_CIPHER_CTX_free(ctx->ctx);
#endif
    free(ctx);
}

bool PltGenerateRandomData(unsigned char* data, int length) {
    if (length == 0) {
        return true;
    }
    if (data == NULL || length < 0) {
        return false;
    }

#ifdef USE_PSA_CRYPTO
    if (!ensurePsaCryptoInit()) {
        Limelog("Initializing PSA crypto failed!\n");
        LC_ASSERT(false);
        return false;
    }

    if (psa_generate_random(data, length) != PSA_SUCCESS) {
        Limelog("Generating random data failed!\n");
        LC_ASSERT(false);
        return false;
    }
#else
    if (RAND_bytes(data, length) != 1) {
        Limelog("Generating random data failed!\n");
        LC_ASSERT(false);
        return false;
    }
#endif

    return true;
}

#define SDS_SHA384_DIGEST_LEN 48

void PltSecureZeroMemory(void* ptr, size_t len) {
    if (ptr == NULL || len == 0) {
        return;
    }
#ifdef USE_PSA_CRYPTO
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
#else
    OPENSSL_cleanse(ptr, len);
#endif
}

static bool hmacSha384Compute(const unsigned char* key, size_t keyLen,
                              const unsigned char* data, size_t dataLen,
                              unsigned char outMac[SDS_SHA384_DIGEST_LEN]) {
#ifdef USE_PSA_CRYPTO
    if (!ensurePsaCryptoInit()) {
        return false;
    }
    psa_key_attributes_t attrs = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attrs, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attrs, keyLen * 8);
    psa_set_key_usage_flags(&attrs, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attrs, PSA_ALG_HMAC(PSA_ALG_SHA_384));

    psa_key_id_t keyId = PSA_KEY_ID_NULL;
    if (psa_import_key(&attrs, key, keyLen, &keyId) != PSA_SUCCESS) {
        psa_reset_key_attributes(&attrs);
        return false;
    }
    psa_reset_key_attributes(&attrs);

    size_t macLen = 0;
    psa_status_t st = psa_mac_compute(keyId, PSA_ALG_HMAC(PSA_ALG_SHA_384),
                                      data, dataLen,
                                      outMac, SDS_SHA384_DIGEST_LEN, &macLen);
    psa_destroy_key(keyId);
    return st == PSA_SUCCESS && macLen == SDS_SHA384_DIGEST_LEN;
#else
    unsigned int macLen = 0;
    unsigned char* res = HMAC(EVP_sha384(),
                              key, (int)keyLen,
                              data, dataLen,
                              outMac, &macLen);
    return res != NULL && macLen == SDS_SHA384_DIGEST_LEN;
#endif
}

bool PltHkdfSha384(const unsigned char* ikm, size_t ikmLen,
                   const unsigned char* salt, size_t saltLen,
                   const unsigned char* info, size_t infoLen,
                   unsigned char* outKey, size_t outLen) {
    if (ikm == NULL || ikmLen == 0 || outKey == NULL || outLen == 0) {
        return false;
    }
    if ((saltLen > 0 && salt == NULL) || (infoLen > 0 && info == NULL)) {
        return false;
    }
    if (outLen > 255u * SDS_SHA384_DIGEST_LEN) {
        return false;
    }

    // RFC 5869 Section 2.2: Extract
    unsigned char zeroSalt[SDS_SHA384_DIGEST_LEN] = { 0 };
    const unsigned char* effectiveSalt = (salt != NULL && saltLen > 0) ? salt : zeroSalt;
    size_t effectiveSaltLen = (salt != NULL && saltLen > 0) ? saltLen : sizeof(zeroSalt);

    unsigned char prk[SDS_SHA384_DIGEST_LEN];
    if (!hmacSha384Compute(effectiveSalt, effectiveSaltLen, ikm, ikmLen, prk)) {
        PltSecureZeroMemory(prk, sizeof(prk));
        return false;
    }

    // RFC 5869 Section 2.3: Expand
    size_t blockBufLen = SDS_SHA384_DIGEST_LEN + infoLen + 1;
    unsigned char* blockBuf = (unsigned char*)malloc(blockBufLen);
    if (blockBuf == NULL) {
        PltSecureZeroMemory(prk, sizeof(prk));
        return false;
    }

    unsigned char tPrev[SDS_SHA384_DIGEST_LEN] = { 0 };
    size_t tPrevLen = 0;
    size_t offset = 0;
    uint8_t counter = 1;
    bool ok = true;

    while (offset < outLen) {
        size_t pos = 0;
        if (tPrevLen > 0) {
            memcpy(blockBuf + pos, tPrev, tPrevLen);
            pos += tPrevLen;
        }
        if (infoLen > 0) {
            memcpy(blockBuf + pos, info, infoLen);
            pos += infoLen;
        }
        blockBuf[pos++] = counter++;

        if (!hmacSha384Compute(prk, sizeof(prk), blockBuf, pos, tPrev)) {
            ok = false;
            break;
        }
        tPrevLen = sizeof(tPrev);

        size_t toCopy = outLen - offset;
        if (toCopy > sizeof(tPrev)) {
            toCopy = sizeof(tPrev);
        }
        memcpy(outKey + offset, tPrev, toCopy);
        offset += toCopy;
    }

    PltSecureZeroMemory(blockBuf, blockBufLen);
    free(blockBuf);
    PltSecureZeroMemory(tPrev, sizeof(tPrev));
    PltSecureZeroMemory(prk, sizeof(prk));
    if (!ok) {
        PltSecureZeroMemory(outKey, outLen);
    }
    return ok;
}

typedef struct _PLT_CHANNEL_KEY_CACHE {
    atomic_flag lock;
    bool valid;
    unsigned char masterKey[SDS_CHANNEL_KEY_LEN];
    unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN];
    unsigned char keys[5][SDS_CHANNEL_KEY_LEN];
} PLT_CHANNEL_KEY_CACHE;

static PLT_CHANNEL_KEY_CACHE channelKeyCache = {
    .lock = ATOMIC_FLAG_INIT,
    .valid = false,
};

static const char* const channelKdfLabels[5] = {
    "sds-stream-control-v2",
    "sds-stream-video-v2",
    "sds-stream-audio-v2",
    "sds-stream-mic-v2",
    "sds-stream-rtsp-v2",
};

static inline void lockChannelKeyCache(void) {
    while (atomic_flag_test_and_set_explicit(&channelKeyCache.lock, memory_order_acquire)) {
    }
}

static inline void unlockChannelKeyCache(void) {
    atomic_flag_clear_explicit(&channelKeyCache.lock, memory_order_release);
}

static bool deriveChannelKeysLocked(const unsigned char* masterKey, int masterKeyLen,
                                    const unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN]) {
    if (masterKey == NULL || masterKeyLen != SDS_CHANNEL_KEY_LEN || salt == NULL) {
        return false;
    }
    unsigned char derived[5][SDS_CHANNEL_KEY_LEN];
    for (int i = 0; i < 5; i++) {
        const char* label = channelKdfLabels[i];
        if (!PltHkdfSha384(masterKey, (size_t)masterKeyLen,
                           salt, SDS_CHANNEL_KDF_SALT_LEN,
                           (const unsigned char*)label, strlen(label),
                           derived[i], SDS_CHANNEL_KEY_LEN)) {
            PltSecureZeroMemory(derived, sizeof(derived));
            return false;
        }
    }
    memcpy(channelKeyCache.masterKey, masterKey, SDS_CHANNEL_KEY_LEN);
    memcpy(channelKeyCache.salt, salt, SDS_CHANNEL_KDF_SALT_LEN);
    memcpy(channelKeyCache.keys, derived, sizeof(derived));
    channelKeyCache.valid = true;
    PltSecureZeroMemory(derived, sizeof(derived));
    return true;
}

bool PltInitChannelKeyCache(const unsigned char* masterKey, int masterKeyLen,
                            const unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN]) {
    lockChannelKeyCache();
    bool ok = deriveChannelKeysLocked(masterKey, masterKeyLen, salt);
    if (!ok) {
        channelKeyCache.valid = false;
        PltSecureZeroMemory(channelKeyCache.masterKey, sizeof(channelKeyCache.masterKey));
        PltSecureZeroMemory(channelKeyCache.salt, sizeof(channelKeyCache.salt));
        PltSecureZeroMemory(channelKeyCache.keys, sizeof(channelKeyCache.keys));
    }
    unlockChannelKeyCache();
    return ok;
}

void PltClearChannelKeyCache(void) {
    lockChannelKeyCache();
    channelKeyCache.valid = false;
    PltSecureZeroMemory(channelKeyCache.masterKey, sizeof(channelKeyCache.masterKey));
    PltSecureZeroMemory(channelKeyCache.salt, sizeof(channelKeyCache.salt));
    PltSecureZeroMemory(channelKeyCache.keys, sizeof(channelKeyCache.keys));
    unlockChannelKeyCache();
}

bool PltGetCachedChannelKey(const unsigned char* masterKey, int masterKeyLen,
                            const unsigned char salt[SDS_CHANNEL_KDF_SALT_LEN],
                            PLT_CRYPTO_CHANNEL channel,
                            unsigned char outKey[SDS_CHANNEL_KEY_LEN]) {
    if (masterKey == NULL || masterKeyLen != SDS_CHANNEL_KEY_LEN || salt == NULL || outKey == NULL) {
        return false;
    }
    if (channel < PLT_CHANNEL_CONTROL || channel > PLT_CHANNEL_RTSP) {
        return false;
    }

    lockChannelKeyCache();
    bool ok = true;
    if (!channelKeyCache.valid ||
            memcmp(channelKeyCache.masterKey, masterKey, SDS_CHANNEL_KEY_LEN) != 0 ||
            memcmp(channelKeyCache.salt, salt, SDS_CHANNEL_KDF_SALT_LEN) != 0) {
        ok = deriveChannelKeysLocked(masterKey, masterKeyLen, salt);
    }
    if (ok) {
        memcpy(outKey, channelKeyCache.keys[channel - PLT_CHANNEL_CONTROL], SDS_CHANNEL_KEY_LEN);
    }
    unlockChannelKeyCache();
    return ok;
}
