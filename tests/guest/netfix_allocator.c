// SPDX-License-Identifier: GPL-3.0-or-later
// Independent, credential-free allocation and ARM64 atomic regression.
// Synthetic buffers only; no device I/O, network, or changes to malloc policy.
#include <CoreMedia/CoreMedia.h>
#include <mach/mach_time.h>
#include <malloc/malloc.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { THREADS = 4, ROUNDS = 4096, SLOTS = 32 };
static _Atomic(uint64_t) counter;
static atomic_int failed;
struct block {
    uint32_t size;
    uint32_t seed;
    unsigned char data[];
};
static _Atomic(struct block *) slots[SLOTS];

static uint64_t elapsed_ms(uint64_t start) {
    mach_timebase_info_data_t tb;
    if (mach_timebase_info(&tb) != KERN_SUCCESS || !tb.denom) return 0;
    return (uint64_t)(((__uint128_t)(mach_absolute_time() - start) * tb.numer) / tb.denom / 1000000);
}

// Test the actual LSE CAS instruction, including the returned old value
// on a failed comparison. The compiler cannot substitute an LL/SC loop.
static uint64_t casal64(uint64_t *slot, uint64_t expected, uint64_t desired) {
    __asm__ volatile("casal %x0, %x2, [%x3]"
                     : "+&r"(expected), "+m"(*slot)
                     : "r"(desired), "r"(slot)
                     : "memory");
    return expected;
}
static int atomic_check(void) {
    _Alignas(8) uint64_t word = 7;
    uint64_t old1 = casal64(&word, 7, 11);
    if (old1 != 7 || word != 11) return 0;
    uint64_t old2 = casal64(&word, 7, 13);
    return old2 == 11 && word == 11;
}

static unsigned char pattern(uint32_t seed, uint32_t offset) {
    return (unsigned char)(seed * 17u + offset * 31u);
}

static int local_allocations(void) {
    static const size_t sizes[] = {8, 16, 24, 32, 48, 64, 128, 256, 512, 1024, 4096, 16384};
    for (unsigned i = 0; i < ROUNDS; ++i) {
        size_t n = sizes[i % (sizeof sizes / sizeof sizes[0])];
        unsigned char *p = calloc(n, 1);
        if (!p) return 0;
        if (malloc_size(p) < n) { free(p); return 0; }
        for (size_t j = 0; j < n; ++j) {
            if (p[j] != 0) { free(p); return 0; }
            p[j] = pattern(i, (uint32_t)j);
        }
        unsigned char *q = realloc(p, n + 32);
        if (!q) { free(p); return 0; }
        for (size_t j = 0; j < n; ++j) {
            if (q[j] != pattern(i, (uint32_t)j)) { free(q); return 0; }
        }
        free(q);
    }
    return 1;
}

// Ownership of each published block passes through atomic exchange. An
// old pointer belongs exclusively to its recipient, even when it came
// from another thread's allocator magazine. Never access a published block.
static int check_and_free(struct block *p) {
    if (!p) return 1;
    size_t usable = malloc_size(p);
    int ok = usable >= sizeof *p && p->size >= 8 && p->size <= 1024
        && p->size <= usable - sizeof *p;
    if (ok) {
        for (uint32_t j = 0; j < p->size; ++j)
            if (p->data[j] != pattern(p->seed, j)) { ok = 0; break; }
    }
    free(p);
    return ok;
}
static void *worker(void *opaque) {
    uint32_t id = (uint32_t)(uintptr_t)opaque;
    for (uint32_t i = 0; i < ROUNDS && !atomic_load(&failed); ++i) {
        uint32_t n = 8u + ((i * 13u + id * 7u) & 1015u);
        struct block *p = malloc(sizeof *p + n);
        if (!p) { atomic_store(&failed, 1); break; }
        p->size = n;
        p->seed = i + id * ROUNDS;
        for (uint32_t j = 0; j < n; ++j) p->data[j] = pattern(p->seed, j);
        struct block *old = atomic_exchange_explicit(&slots[i % SLOTS], p, memory_order_acq_rel);
        if (!check_and_free(old)) { atomic_store(&failed, 1); break; }
        uint64_t expected = atomic_load_explicit(&counter, memory_order_relaxed);
        unsigned tries = 0;
        while (!atomic_compare_exchange_weak_explicit(&counter, &expected, expected + 1,
                                                       memory_order_acq_rel, memory_order_relaxed)) {
            if (++tries == 100000) { atomic_store(&failed, 1); return NULL; }
        }
    }
    return NULL;
}
static int threaded_allocations(void) {
    pthread_t threads[THREADS];
    unsigned created = 0;
    for (unsigned i = 0; i < THREADS; ++i) {
        if (pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)i)) {
            atomic_store(&failed, 1);
            break;
        }
        ++created;
    }
    for (unsigned i = 0; i < created; ++i) {
        if (pthread_join(threads[i], NULL)) return 0;
    }
    for (unsigned i = 0; i < SLOTS; ++i)
        if (!check_and_free(atomic_exchange(&slots[i], NULL))) atomic_store(&failed, 1);
    uint64_t count = atomic_load(&counter);
    printf("NETFIX_ALLOC_COUNTER actual=%llu expected=%u\n",
           (unsigned long long)count, (unsigned)(THREADS * ROUNDS));
    return created == THREADS && !atomic_load(&failed) && count == THREADS * ROUNDS;
}

// Public CoreMedia API: create, fill, read, and release a small owned buffer.
// This exercises the allocation path in a media framework without requiring
// an audio device, a decoder, GPU, a user account, or an active player.
static int media_buffers(void) {
    unsigned char input[256], output[256];
    for (unsigned i = 0; i < 512; ++i) {
        for (unsigned j = 0; j < sizeof input; ++j) input[j] = pattern(i, j);
        CMBlockBufferRef buf = NULL;
        OSStatus status = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault, NULL, sizeof input, kCFAllocatorDefault,
            NULL, 0, sizeof input, kCMBlockBufferAssureMemoryNowFlag, &buf);
        if (status || !buf) {
            printf("NETFIX_ALLOC_MEDIA create_status=%d\n", (int)status);
            if (buf) CFRelease(buf);
            return 0;
        }
        status = CMBlockBufferReplaceDataBytes(input, buf, 0, sizeof input);
        if (!status) status = CMBlockBufferCopyDataBytes(buf, 0, sizeof output, output);
        int ok = !status && !memcmp(input, output, sizeof input);
        CFRelease(buf);
        if (!ok) {
            printf("NETFIX_ALLOC_MEDIA data_status=%d\n", (int)status);
            return 0;
        }
    }
    return 1;
}
static int run_phase(const char *name, int (*test)(void)) {
    printf("NETFIX_ALLOC_STAGE phase=%s state=start\n", name);
    uint64_t start = mach_absolute_time();
    int ok = test();
    printf("NETFIX_ALLOC_STAGE phase=%s state=%s elapsed_ms=%llu\n",
           name, ok ? "pass" : "fail", (unsigned long long)elapsed_ms(start));
    return ok;
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    int a = run_phase("lse-cas", atomic_check);
    int b = run_phase("malloc-calloc-realloc", local_allocations);
    int c = run_phase("threaded-cross-free", threaded_allocations);
    int d = run_phase("coremedia-buffers", media_buffers);
    int ok = a && b && c && d;
    printf("NETFIX_ALLOCATOR %s\n", ok ? "PASS" : "FAIL");
    if (ok) puts("done");
    return ok ? 0 : 1;
}
