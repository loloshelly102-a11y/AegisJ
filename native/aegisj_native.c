/*
 * AegisJ native root of trust (ITEM A).
 *
 * One source file for both platforms. The ChaCha20 core is platform-neutral; the
 * #ifdef _WIN32 / POSIX sections only provide diagnostic metadata (they are NOT
 * mixed into the key root, because the build JVM and the injected runtime must
 * derive bit-identical keys on both sides).
 *
 * Exports (JNI):
 *   Java_com_aegisj_nativebridge_NativeRoot_chachaMixNative(key, nonce, input)
 *   Java_com_aegisj_nativebridge_NativeRoot_chachaBlockNative(key, counter, nonce)
 *   Java_com_aegisj_nativebridge_NativeRoot_platformTagNative()
 *   Java_com_aegisj_nativebridge_NativeRoot_nativeAuditNative()
 *
 * chachaMixNative implements RFC 8439 ChaCha20 with an initial block counter of 0.
 * chachaBlockNative exposes one 64-byte keystream block with a caller-supplied
 * counter so the RFC 8439 vector can be checked exactly.
 */
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#  include <windows.h>
#else
#  include <unistd.h>
#  include <sys/types.h>
#endif

/* Diagnostic counter: proves that chachaMix really entered native code. */
static unsigned long long g_native_mix_calls = 0;

/* ---------------- platform-neutral ChaCha20 core ---------------- */

static uint32_t aj_rotl32(uint32_t x, int n) {
    return (x << n) | (x >> (32 - n));
}

static void aj_qr(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = aj_rotl32(*d, 16);
    *c += *d; *b ^= *c; *b = aj_rotl32(*b, 12);
    *a += *b; *d ^= *a; *d = aj_rotl32(*d, 8);
    *c += *d; *b ^= *c; *b = aj_rotl32(*b, 7);
}

static uint32_t aj_le32(const unsigned char *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static void aj_put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFFu);
    p[1] = (unsigned char)((v >> 8) & 0xFFu);
    p[2] = (unsigned char)((v >> 16) & 0xFFu);
    p[3] = (unsigned char)((v >> 24) & 0xFFu);
}

static void aj_block(const unsigned char key[32], uint32_t counter,
                     const unsigned char nonce[12], unsigned char out[64]) {
    static const uint32_t TAU[4] = {
        0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u
    };
    uint32_t state[16];
    uint32_t work[16];
    int i, round;

    state[0] = TAU[0]; state[1] = TAU[1]; state[2] = TAU[2]; state[3] = TAU[3];
    for (i = 0; i < 8; i++) state[4 + i] = aj_le32(key + 4 * i);
    state[12] = counter;
    for (i = 0; i < 3; i++) state[13 + i] = aj_le32(nonce + 4 * i);

    memcpy(work, state, sizeof(state));
    for (round = 0; round < 10; round++) {
        /* column rounds */
        aj_qr(&work[0], &work[4], &work[8],  &work[12]);
        aj_qr(&work[1], &work[5], &work[9],  &work[13]);
        aj_qr(&work[2], &work[6], &work[10], &work[14]);
        aj_qr(&work[3], &work[7], &work[11], &work[15]);
        /* diagonal rounds */
        aj_qr(&work[0], &work[5], &work[10], &work[15]);
        aj_qr(&work[1], &work[6], &work[11], &work[12]);
        aj_qr(&work[2], &work[7], &work[8],  &work[13]);
        aj_qr(&work[3], &work[4], &work[9],  &work[14]);
    }
    for (i = 0; i < 16; i++) aj_put32(out + 4 * i, work[i] + state[i]);
}

/* Copy exactly min(len, cap) bytes of a Java byte[] into a native buffer. */
static int aj_get_bytes(JNIEnv *env, jbyteArray src, unsigned char *dst, jsize cap) {
    jsize n;
    if (src == NULL) return 0;
    n = (*env)->GetArrayLength(env, src);
    if (n > cap) n = cap;
    (*env)->GetByteArrayRegion(env, src, 0, n, (jbyte *)dst);
    return (int)n;
}

/* ---------------- JNI exports ---------------- */

JNIEXPORT jbyteArray JNICALL
Java_com_aegisj_nativebridge_NativeRoot_chachaMixNative(
        JNIEnv *env, jclass cls, jbyteArray jkey, jbyteArray jnonce, jbyteArray jinput) {
    unsigned char key[32], nonce[12];
    jbyteArray out;
    jsize inLen, offset;
    jbyte *inBuf, *outBuf;
    unsigned char block[64];
    uint32_t counter = 0;

    (void)cls;
    g_native_mix_calls++;
    if (aj_get_bytes(env, jkey, key, 32) != 32) return NULL;
    if (aj_get_bytes(env, jnonce, nonce, 12) != 12) return NULL;
    if (jinput == NULL) return NULL;
    inLen = (*env)->GetArrayLength(env, jinput);
    out = (*env)->NewByteArray(env, inLen);
    if (out == NULL) return NULL;
    if (inLen == 0) return out;

    inBuf = (*env)->GetByteArrayElements(env, jinput, NULL);
    if (inBuf == NULL) { (*env)->DeleteLocalRef(env, out); return NULL; }
    outBuf = (*env)->GetByteArrayElements(env, out, NULL);
    if (outBuf == NULL) {
        (*env)->ReleaseByteArrayElements(env, jinput, inBuf, JNI_ABORT);
        (*env)->DeleteLocalRef(env, out);
        return NULL;
    }

    for (offset = 0; offset < inLen; offset += 64) {
        jsize chunk = inLen - offset;
        jsize i;
        if (chunk > 64) chunk = 64;
        aj_block(key, counter++, nonce, block);
        for (i = 0; i < chunk; i++) {
            outBuf[offset + i] = (jbyte)((unsigned char)inBuf[offset + i] ^ block[i]);
        }
    }
    (*env)->ReleaseByteArrayElements(env, out, outBuf, 0);
    (*env)->ReleaseByteArrayElements(env, jinput, inBuf, JNI_ABORT);
    return out;
}

JNIEXPORT jbyteArray JNICALL
Java_com_aegisj_nativebridge_NativeRoot_chachaBlockNative(
        JNIEnv *env, jclass cls, jbyteArray jkey, jint counter, jbyteArray jnonce) {
    unsigned char key[32], nonce[12], block[64];
    jbyteArray out;
    (void)cls;
    if (aj_get_bytes(env, jkey, key, 32) != 32) return NULL;
    if (aj_get_bytes(env, jnonce, nonce, 12) != 12) return NULL;
    aj_block(key, (uint32_t)counter, nonce, block);
    out = (*env)->NewByteArray(env, 64);
    if (out == NULL) return NULL;
    (*env)->SetByteArrayRegion(env, out, 0, 64, (const jbyte *)block);
    return out;
}

JNIEXPORT jlong JNICALL
Java_com_aegisj_nativebridge_NativeRoot_nativeMixCountNative(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (jlong)g_native_mix_calls;
}

JNIEXPORT jstring JNICALL
Java_com_aegisj_nativebridge_NativeRoot_platformTagNative(JNIEnv *env, jclass cls) {
    (void)cls;
#ifdef _WIN32
    return (*env)->NewStringUTF(env, "NATIVE-WIN32");
#else
    return (*env)->NewStringUTF(env, "NATIVE-POSIX");
#endif
}

JNIEXPORT jstring JNICALL
Java_com_aegisj_nativebridge_NativeRoot_nativeAuditNative(JNIEnv *env, jclass cls) {
    char buf[96];
    (void)cls;
#ifdef _WIN32
    DWORD pid = GetCurrentProcessId();
    /* Diagnostic only - never fed into the key root. */
    snprintf(buf, sizeof(buf), "WIN32 pid=%lu arch=x64", (unsigned long)pid);
#else
    pid_t pid = getpid();
    snprintf(buf, sizeof(buf), "POSIX pid=%ld", (long)pid);
#endif
    return (*env)->NewStringUTF(env, buf);
}
