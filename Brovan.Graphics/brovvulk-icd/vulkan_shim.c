#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#define VK_USE_PLATFORM_WIN32_KHR 1
#include <vulkan/vulkan.h>
#include "obj/generated/brovvulk_gen.h"
#include "obj/generated/brovvulk_gen_protos.h"

#define IOCTL_BROVVULK_GEN 0x80002004u

#if defined(_MSC_VER)
#define BVK_INLINE __forceinline
#else
#define BVK_INLINE inline __attribute__((always_inline))
#endif

#if defined(_M_X64) || defined(__x86_64__)
#define BVK_TEB_PTR(off) ((void*)__readgsqword((unsigned long)(off)))
#elif defined(_M_IX86) || defined(__i386__)
#define BVK_TEB_PTR(off) ((void*)__readfsdword((unsigned long)(off)))
#else
#error "BVK_TEB_PTR needs the TEB segment of this architecture"
#endif

static HANDLE g_dev = INVALID_HANDLE_VALUE;

static HANDLE brov_dev(void)
{
    if (g_dev == INVALID_HANDLE_VALUE)
    {
        g_dev = CreateFileW(L"\\\\.\\BrovVulk",
            GENERIC_READ | GENERIC_WRITE,
            0, NULL, OPEN_EXISTING, 0, NULL);
    }
    return g_dev;
}

VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateInstanceLayerProperties(
    uint32_t* pPropertyCount, VkLayerProperties* pProperties)
{
    (void)pProperties;
    if (pPropertyCount)
        *pPropertyCount = 0;
    return VK_SUCCESS;
}

// Device layers are deprecated, the spec lets a loader report none.
VKAPI_ATTR VkResult VKAPI_CALL vkEnumerateDeviceLayerProperties(
    VkPhysicalDevice physicalDevice, uint32_t* pPropertyCount, VkLayerProperties* pProperties)
{
    (void)physicalDevice;
    (void)pProperties;
    if (pPropertyCount)
        *pPropertyCount = 0;
    return VK_SUCCESS;
}

#define BVK_HDR 8u

// A request with a len of 0 could not be built.
typedef struct
{
    unsigned char* buf;
    unsigned char* end;
    unsigned int cap, len, count;
    VkCommandBuffer cb;
} bvk_stream;

typedef unsigned char* (*bvk_struct_encoder)(bvk_stream*, unsigned char*, const unsigned char*);

#define BVK_RECENT_RECORDINGS 4u

typedef struct
{
    bvk_stream request;
    bvk_stream* recent[BVK_RECENT_RECORDINGS];
} bvk_thread;

static DWORD bvk_rq_tls = TLS_OUT_OF_INDEXES;

static int bvk_grow(void** p, uint32_t* cap, uint32_t need, size_t elem, uint32_t first)
{
    if (need <= *cap)
        return 1;
    uint32_t nc = *cap ? *cap : first;
    while (nc < need)
    {
        if (nc > 0x40000000u)
            return 0;
        nc *= 2u;
    }
    void* np = realloc(*p, (size_t)nc * elem);
    if (!np)
        return 0;
    *p = np;
    *cap = nc;
    return 1;
}

// Same result as TlsGetValue, read from the TEB as kernelbase reads it. Unlike TlsGetValue, it leaves LastError alone.
static BVK_INLINE bvk_thread* bvk_thread_find(void)
{
    DWORD i = bvk_rq_tls;
    if (i < TLS_MINIMUM_AVAILABLE)
        return (bvk_thread*)BVK_TEB_PTR(offsetof(TEB, TlsSlots) + i * sizeof(void*));
    void** expansion = (void**)BVK_TEB_PTR(offsetof(TEB, TlsExpansionSlots));
    return expansion ? (bvk_thread*)expansion[i - TLS_MINIMUM_AVAILABLE] : NULL;
}

static bvk_thread* bvk_thread_create(void)
{
    bvk_thread* t = (bvk_thread*)calloc(1, sizeof(bvk_thread));
    if (t && !TlsSetValue(bvk_rq_tls, t))
    {
        free(t);
        return NULL;
    }
    return t;
}

static void bvk_thread_release(void)
{
    bvk_thread* t = bvk_thread_find();
    if (!t)
        return;
    TlsSetValue(bvk_rq_tls, NULL);
    free(t->request.buf);
    free(t);
}

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved)
{
    (void)instance;
    if (reason == DLL_PROCESS_ATTACH)
    {
        bvk_rq_tls = TlsAlloc();
        return bvk_rq_tls != TLS_OUT_OF_INDEXES;
    }
    if (bvk_rq_tls == TLS_OUT_OF_INDEXES)
        return TRUE;
    if (reason == DLL_THREAD_DETACH)
        bvk_thread_release();
    // NT: reserved is non-NULL at process exit, when the heap can be inconsistent. The OS reclaims the memory.
    else if (reason == DLL_PROCESS_DETACH && reserved == NULL)
    {
        bvk_thread_release();
        TlsFree(bvk_rq_tls);
    }
    return TRUE;
}

static int bvk_stream_grow(bvk_stream* s, uint64_t need)
{
    if (need > UINT32_MAX || !bvk_grow((void**)&s->buf, &s->cap, (uint32_t)need, 1, 8192u))
        return 0;
    s->end = s->buf + s->cap;
    return 1;
}

static unsigned char* bvk_need_more(bvk_stream* s, unsigned char* p, uint64_t bytes)
{
    size_t used = (size_t)(p - s->buf);
    return bvk_stream_grow(s, used + bytes) ? s->buf + used : NULL;
}

// The encoders carry the write position in p. NULL means that the stream could not grow.
static BVK_INLINE unsigned char* bvk_need(bvk_stream* s, unsigned char* p, uint64_t bytes)
{
    return (uint64_t)(size_t)(s->end - p) >= bytes ? p : bvk_need_more(s, p, bytes);
}

static BVK_INLINE unsigned char* bvk_put_bytes(unsigned char* p, const void* v, size_t bytes)
{
    memcpy(p, v, bytes);
    return p + bytes;
}

static BVK_INLINE unsigned char* bvk_put_u32(unsigned char* p, uint32_t v) { return bvk_put_bytes(p, &v, 4); }

static BVK_INLINE unsigned char* bvk_put_u64(unsigned char* p, uint64_t v) { return bvk_put_bytes(p, &v, 8); }

static BVK_INLINE unsigned char* bvk_put_scalar(unsigned char* p, const void* field, int nsize, int wsize)
{
    if (nsize >= wsize)
        return bvk_put_bytes(p, field, (size_t)wsize);

    uint64_t wide = 0;
    memcpy(&wide, field, (size_t)nsize);
    return bvk_put_bytes(p, &wide, (size_t)wsize);
}

static BVK_INLINE uint32_t bvk_u32_at(const unsigned char* p) { return *(const uint32_t*)p; }

static BVK_INLINE const unsigned char* bvk_ptr_at(const unsigned char* p) { return *(const unsigned char* const*)p; }

static BVK_INLINE uint32_t bvk_len_at(const unsigned char* p, int nsize) { return nsize == 8 ? (uint32_t)*(const uint64_t*)p : *(const uint32_t*)p; }

static BVK_INLINE int bvk_selected(uint32_t type, uint32_t mask) { return type < 32 && (mask >> type & 1); }

static BVK_INLINE unsigned char* bvk_w_u32(bvk_stream* s, unsigned char* p, uint32_t v)
{
    return (p = bvk_need(s, p, 4)) ? bvk_put_u32(p, v) : NULL;
}

static BVK_INLINE unsigned char* bvk_w_array(bvk_stream* s, unsigned char* p, const unsigned char* v, uint32_t n, int elem)
{
    uint64_t bytes = (uint64_t)n * (uint32_t)elem;
    return (p = bvk_need(s, p, bytes)) ? bvk_put_bytes(p, v, (size_t)bytes) : NULL;
}

static unsigned char* bvk_w_scalars(bvk_stream* s, unsigned char* p, const unsigned char* v, uint32_t n, int nsize, int wsize)
{
    if (nsize == wsize)
        return bvk_w_array(s, p, v, n, wsize);
    p = bvk_need(s, p, (uint64_t)n * (uint32_t)wsize);
    for (uint32_t k = 0; p && k < n; k++)
        p = bvk_put_scalar(p, v + (size_t)k * (size_t)nsize, nsize, wsize);
    return p;
}

static unsigned char* bvk_w_structs(bvk_stream* s, unsigned char* p, bvk_struct_encoder encode, const unsigned char* v, uint32_t n, int nsize)
{
    for (uint32_t k = 0; p && k < n; k++)
        p = encode(s, p, v + (size_t)k * (size_t)nsize);
    return p;
}

static unsigned char* bvk_w_string(bvk_stream* s, unsigned char* p, const char* v)
{
    uint32_t n = v ? (uint32_t)strlen(v) + 1 : 0;
    return (p = bvk_w_u32(s, p, n)) && n ? bvk_w_array(s, p, (const unsigned char*)v, n, 1) : p;
}

static unsigned char* bvk_w_strings(bvk_stream* s, unsigned char* p, const char* const* v, uint32_t n)
{
    for (uint32_t k = 0; p && k < n; k++)
        p = bvk_w_string(s, p, v[k]);
    return p;
}

static BVK_INLINE void bvk_r_scalar(void* field, const unsigned char* src, int nsize, int wsize)
{
    memcpy(field, src, (size_t)(nsize < wsize ? nsize : wsize));
}

static BVK_INLINE uint32_t bvk_handle_at(const unsigned char* p, uint32_t k, int nsize)
{
    const unsigned char* e = p + (size_t)k * (size_t)nsize;
    return nsize == 8 ? (uint32_t)(*(const uint64_t*)e) : (uint32_t)(uintptr_t)(*(void* const*)e);
}

static BVK_INLINE void bvk_handle_put(void* p, uint32_t k, int nsize, uint32_t id)
{
    unsigned char* e = (unsigned char*)p + (size_t)k * (size_t)nsize;
    if (nsize == 8)
        *(uint64_t*)e = id;
    else
        *(void**)e = (void*)(uintptr_t)id;
}

static BVK_INLINE unsigned char* bvk_w_handles(bvk_stream* s, unsigned char* p, const unsigned char* v, uint32_t n, int nsize)
{
    p = bvk_need(s, p, (uint64_t)n * 4);
    for (uint32_t k = 0; p && k < n; k++)
        p = bvk_put_u32(p, bvk_handle_at(v, k, nsize));
    return p;
}

static void bvk_rq_reset(void)
{
    bvk_thread* t = bvk_thread_find();
    if (!t)
        t = bvk_thread_create();
    if (t)
        t->request.len = t->request.cap >= BVK_HDR || bvk_stream_grow(&t->request, BVK_HDR) ? BVK_HDR : 0;
}

static BVK_INLINE bvk_stream* bvk_rq_stream(void)
{
    bvk_thread* t = bvk_thread_find();
    return t ? &t->request : NULL;
}

static bvk_stream* bvk_rq_built(void)
{
    bvk_stream* rq = bvk_rq_stream();
    return rq && rq->len != 0 ? rq : NULL;
}

static void bvk_rq_close(const unsigned char* p)
{
    bvk_stream* rq = bvk_rq_stream();
    if (rq)
        rq->len = p ? (unsigned int)(p - rq->buf) : 0;
}

static void bvk_rq_u32(uint32_t v)
{
    bvk_stream* rq = bvk_rq_built();
    if (rq)
        bvk_rq_close(bvk_w_u32(rq, rq->buf + rq->len, v));
}

static void bvk_rq_u64(uint64_t v)
{
    bvk_stream* rq = bvk_rq_built();
    if (rq)
        bvk_rq_close(bvk_w_array(rq, rq->buf + rq->len, (const unsigned char*)&v, 1, 8));
}

static void bvk_rq_struct(bvk_struct_encoder encode, const void* v)
{
    bvk_stream* rq = bvk_rq_built();
    if (rq)
        bvk_rq_close(encode(rq, rq->buf + rq->len, (const unsigned char*)v));
}

static void bvk_post_flush(void);

static int bvk_rq_send(uint32_t cmd, void* out, uint32_t outCap, uint32_t* outLen)
{
    HANDLE h = brov_dev();
    if (h == INVALID_HANDLE_VALUE)
        return VK_ERROR_INITIALIZATION_FAILED;

    bvk_stream* rq = bvk_rq_built();
    if (!rq)
        return VK_ERROR_OUT_OF_HOST_MEMORY;

    bvk_post_flush();

    uint32_t plen = rq->len - BVK_HDR;
    memcpy(rq->buf + 0, &cmd, 4);
    memcpy(rq->buf + 4, &plen, 4);

    DWORD ret = 0;
    BOOL ok = DeviceIoControl(h, IOCTL_BROVVULK_GEN, rq->buf, rq->len, out, outCap, &ret, NULL);
    if (!ok || ret < 4)
        return VK_ERROR_INITIALIZATION_FAILED;

    if (ret > outCap)
        return VK_ERROR_OUT_OF_HOST_MEMORY;

    if (outLen)
        *outLen = ret;
    int vkres;
    memcpy(&vkres, out, 4);
    return vkres;
}

typedef struct
{
    uint32_t id;
    uint64_t size;
    void* map;
    void* bounce;
    int mapActive;
} bvk_mem_entry;

static SRWLOCK bvk_mem_lock = SRWLOCK_INIT;
static bvk_mem_entry* bvk_mem_tab;
static unsigned int bvk_mem_count;
static unsigned int bvk_mem_cap;
static uint32_t bvk_hostvis_types;

static void bvk_note_memprops(const VkPhysicalDeviceMemoryProperties* p)
{
    uint32_t bits = 0;
    uint32_t n = p->memoryTypeCount < 32 ? p->memoryTypeCount : 32;
    for (uint32_t i = 0; i < n; i++)
        if (p->memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
            bits |= 1u << i;
    bvk_hostvis_types = bits;
}

static bvk_mem_entry* bvk_mem_find(uint32_t id)
{
    for (unsigned int i = 0; i < bvk_mem_count; i++)
        if (bvk_mem_tab[i].id == id)
            return &bvk_mem_tab[i];
    return NULL;
}

static void bvk_mem_add(uint32_t id, uint64_t size, void* bounce)
{
    AcquireSRWLockExclusive(&bvk_mem_lock);
    if (bvk_mem_count == bvk_mem_cap)
    {
        unsigned int nc = bvk_mem_cap ? bvk_mem_cap * 2u : 64u;
        bvk_mem_entry* nt = (bvk_mem_entry*)realloc(bvk_mem_tab, nc * sizeof(bvk_mem_entry));
        if (!nt)
        {
            ReleaseSRWLockExclusive(&bvk_mem_lock);
            return;
        }
        bvk_mem_tab = nt;
        bvk_mem_cap = nc;
    }
    bvk_mem_tab[bvk_mem_count].id = id;
    bvk_mem_tab[bvk_mem_count].size = size;
    bvk_mem_tab[bvk_mem_count].map = NULL;
    bvk_mem_tab[bvk_mem_count].bounce = bounce;
    bvk_mem_tab[bvk_mem_count].mapActive = 0;
    bvk_mem_count++;
    ReleaseSRWLockExclusive(&bvk_mem_lock);
}

static int bvk_mem_size(uint32_t id, uint64_t* size)
{
    AcquireSRWLockShared(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    if (e)
        *size = e->size;
    ReleaseSRWLockShared(&bvk_mem_lock);
    return e != NULL;
}

static int bvk_mem_mapped(uint32_t id)
{
    AcquireSRWLockShared(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    int mapped = e != NULL && e->mapActive;
    ReleaseSRWLockShared(&bvk_mem_lock);
    return mapped;
}

static void* bvk_mem_bounce(uint32_t id)
{
    AcquireSRWLockShared(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    void* bounce = e ? e->bounce : NULL;
    ReleaseSRWLockShared(&bvk_mem_lock);
    return bounce;
}

static void bvk_mem_setmap(uint32_t id, void* map)
{
    AcquireSRWLockExclusive(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    if (e)
    {
        e->map = map;
        e->mapActive = 1;
    }
    ReleaseSRWLockExclusive(&bvk_mem_lock);
}

static void bvk_mem_clearmap(uint32_t id)
{
    AcquireSRWLockExclusive(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    void* map = NULL;
    if (e)
    {
        map = e->map;
        e->map = NULL;
        e->mapActive = 0;
    }
    ReleaseSRWLockExclusive(&bvk_mem_lock);
    if (map)
        VirtualFree(map, 0, MEM_RELEASE);
}

static void bvk_mem_remove(uint32_t id)
{
    AcquireSRWLockExclusive(&bvk_mem_lock);
    bvk_mem_entry* e = bvk_mem_find(id);
    void* map = NULL;
    void* bounce = NULL;
    if (e)
    {
        map = e->map;
        bounce = e->bounce;
        *e = bvk_mem_tab[--bvk_mem_count];
    }
    ReleaseSRWLockExclusive(&bvk_mem_lock);
    if (map)
        VirtualFree(map, 0, MEM_RELEASE);
    if (bounce)
        VirtualFree(bounce, 0, MEM_RELEASE);
}

#include "obj/generated/brovvulk_structs.h"

static const bvk_struct_encoder bvk_chain_encoders[sizeof(bvk_struct_counts) / sizeof(bvk_struct_counts[0])];

static unsigned char* bvk_w_chain(bvk_stream* s, unsigned char* p, const unsigned char* node)
{
    for (; node; node = bvk_ptr_at(node + BVK_PNEXT_OFF))
    {
        int sid = bvk_pnext_sid(bvk_u32_at(node));
        if (sid < 0)
            continue;
        if (!(p = bvk_need(s, p, 8)))
            return NULL;
        p = bvk_put_u32(p, 1);
        p = bvk_put_u32(p, (uint32_t)sid);
        return bvk_chain_encoders[sid](s, p, node);
    }
    return bvk_w_u32(s, p, 0);
}

static unsigned char* bvk_w_out_chain(bvk_stream* s, unsigned char* p, const void* first)
{
    for (const unsigned char* node = (const unsigned char*)first; p && node; node = bvk_ptr_at(node + BVK_PNEXT_OFF))
    {
        int sid = bvk_pnext_sid(bvk_u32_at(node));
        if (sid < 0)
            continue;
        if (!(p = bvk_need(s, p, 12)))
            return NULL;
        p = bvk_put_u32(p, 1);
        p = bvk_put_u32(p, bvk_u32_at(node));
        p = bvk_put_u32(p, (uint32_t)sid);
    }
    return p;
}

static unsigned int bvk_deser_body(int sid, unsigned char* dst, const unsigned char* in)
{
    const BvkM* mm = bvk_structs[sid];
    int mc = bvk_struct_counts[sid];
    unsigned int off = 0;
    for (int i = 0; i < mc; i++)
    {
        const BvkM* d = &mm[i];
        switch (d->kind)
        {
        case 0:
            bvk_r_scalar(dst + d->offset, in + off, d->nsize, d->size);
            off += (unsigned int)d->size;
            break;
        case 2:
            off += bvk_deser_body(d->sub, dst + d->offset, in + off);
            break;
        default:
            break;
        }
    }
    return off;
}

typedef struct
{
    uint32_t* keys;
    void** vals;
    uint32_t cap, n, reserved;
} bvk_map;

static uint32_t bvk_map_slot(const bvk_map* m, uint32_t key)
{
    return (key * 2654435761u) & (m->cap - 1);
}

static void* bvk_map_get(const bvk_map* m, uint32_t key)
{
    if (!m->cap || !key)
        return NULL;
    for (uint32_t i = bvk_map_slot(m, key);; i = (i + 1) & (m->cap - 1))
    {
        if (m->keys[i] == key)
            return m->vals[i];
        if (!m->keys[i])
            return NULL;
    }
}

static void bvk_map_insert(bvk_map* m, uint32_t key, void* val)
{
    uint32_t i = bvk_map_slot(m, key);
    while (m->keys[i] && m->keys[i] != key)
        i = (i + 1) & (m->cap - 1);
    if (!m->keys[i])
        m->n++;
    m->keys[i] = key;
    m->vals[i] = val;
}

static int bvk_map_grow(bvk_map* m)
{
    if ((m->n + m->reserved + 1) * 2 <= m->cap)
        return 1;
    bvk_map old = *m;
    uint32_t nc = old.cap ? old.cap * 2u : 64u;
    uint32_t* nk = (uint32_t*)calloc(nc, sizeof(uint32_t));
    void** nv = (void**)calloc(nc, sizeof(void*));
    if (!nk || !nv)
    {
        free(nk);
        free(nv);
        return 0;
    }
    m->keys = nk;
    m->vals = nv;
    m->cap = nc;
    m->n = 0;
    for (uint32_t i = 0; i < old.cap; i++)
    {
        if (old.keys[i])
            bvk_map_insert(m, old.keys[i], old.vals[i]);
    }
    free(old.keys);
    free(old.vals);
    return 1;
}

static int bvk_map_put(bvk_map* m, uint32_t key, void* val)
{
    if (!key || !bvk_map_grow(m))
        return 0;
    bvk_map_insert(m, key, val);
    return 1;
}

static int bvk_map_reserve(bvk_map* m)
{
    if (!bvk_map_grow(m))
        return 0;
    m->reserved++;
    return 1;
}

static void bvk_map_unreserve(bvk_map* m)
{
    m->reserved--;
}

static int bvk_map_put_reserved(bvk_map* m, uint32_t key, void* val)
{
    if (!key)
        return 0;
    m->reserved--;
    bvk_map_insert(m, key, val);
    return 1;
}

static void* bvk_map_del(bvk_map* m, uint32_t key)
{
    if (!m->cap || !key)
        return NULL;
    uint32_t i = bvk_map_slot(m, key);
    while (m->keys[i] != key)
    {
        if (!m->keys[i])
            return NULL;
        i = (i + 1) & (m->cap - 1);
    }
    void* val = m->vals[i];
    m->n--;
    for (uint32_t j = (i + 1) & (m->cap - 1); m->keys[j]; j = (j + 1) & (m->cap - 1))
    {
        uint32_t home = bvk_map_slot(m, m->keys[j]);
        if (((j - home) & (m->cap - 1)) >= ((j - i) & (m->cap - 1)))
        {
            m->keys[i] = m->keys[j];
            m->vals[i] = m->vals[j];
            i = j;
        }
    }
    m->keys[i] = 0;
    m->vals[i] = NULL;
    return val;
}

#define BVK_BATCH_ID 0xFFFFFFFEu
#define BVK_BATCH_LIMIT 900000u
#define BVK_BATCH_START (BVK_HDR + 4u)

static int bvk_stream_send(bvk_stream* s, uint32_t cmd)
{
    uint32_t plen = s->len - BVK_HDR;
    memcpy(s->buf + 0, &cmd, 4);
    memcpy(s->buf + 4, &plen, 4);
    memcpy(s->buf + BVK_HDR, &s->count, 4);
    HANDLE h = brov_dev();
    int r = VK_ERROR_INITIALIZATION_FAILED;
    if (h != INVALID_HANDLE_VALUE)
    {
        unsigned char obuf[32];
        DWORD ret = 0;
        BOOL ok = DeviceIoControl(h, IOCTL_BROVVULK_GEN, s->buf, s->len, obuf, sizeof(obuf), &ret, NULL);
        if (ok && ret >= 4)
            memcpy(&r, obuf, 4);
    }
    s->len = BVK_BATCH_START;
    s->count = 0;
    return r;
}

static void bvk_stream_add(bvk_stream* s, unsigned int end, int (*send)(bvk_stream*))
{
    if (s->count != 0 && end > BVK_BATCH_LIMIT)
    {
        unsigned int start = s->len, last = end - start;
        send(s);
        memmove(s->buf + BVK_BATCH_START, s->buf + start, last);
        end = BVK_BATCH_START + last;
    }
    s->len = end;
    s->count++;
}

static SRWLOCK bvk_post_lock = SRWLOCK_INIT;
static bvk_stream bvk_posted;
static int bvk_post_off = -1;

static int bvk_env_flag(const char* name, int* cached)
{
    if (*cached < 0)
    {
        char v[4];
        DWORD n = GetEnvironmentVariableA(name, v, sizeof(v));
        *cached = n == 1 && v[0] == '1';
    }
    return *cached;
}

static int bvk_post_disabled(void)
{
    return bvk_env_flag("BROVVULK_NO_POST", &bvk_post_off);
}

static int bvk_post_send(bvk_stream* s)
{
    return bvk_stream_send(s, BVK_POSTED_ID);
}

// The lock stays held until the posted batch returns, so no ioctl reaches the host ahead of earlier posted work.
static void bvk_post_flush(void)
{
    AcquireSRWLockExclusive(&bvk_post_lock);
    if (bvk_posted.count != 0)
        bvk_post_send(&bvk_posted);
    ReleaseSRWLockExclusive(&bvk_post_lock);
}

// Takes the lock that bvk_post_close gives back, unless it returns NULL.
static unsigned char* bvk_post_open(uint32_t id)
{
    if (bvk_post_disabled())
        return NULL;

    AcquireSRWLockExclusive(&bvk_post_lock);
    if (bvk_posted.len == 0 && bvk_stream_grow(&bvk_posted, 65536u))
        bvk_posted.len = BVK_BATCH_START;
    unsigned char* p = bvk_posted.len != 0 ? bvk_need(&bvk_posted, bvk_posted.buf + bvk_posted.len, 8) : NULL;
    if (!p)
    {
        ReleaseSRWLockExclusive(&bvk_post_lock);
        return NULL;
    }
    // A posted sub-command carries its length, so the host can step over one that fails.
    p = bvk_put_u32(p, id);
    return bvk_put_u32(p, 0);
}

static int bvk_post_close(const unsigned char* p)
{
    if (p)
    {
        unsigned int end = (unsigned int)(p - bvk_posted.buf);
        bvk_put_u32(bvk_posted.buf + bvk_posted.len + 4, end - bvk_posted.len - 8);
        bvk_stream_add(&bvk_posted, end, bvk_post_send);
    }
    ReleaseSRWLockExclusive(&bvk_post_lock);
    return p != NULL;
}

static SRWLOCK bvk_rec_lock = SRWLOCK_INIT;
static bvk_map bvk_recordings;
static bvk_stream** bvk_rec_idle;
static uint32_t bvk_rec_nidle, bvk_rec_idlecap, bvk_rec_made;

static int bvk_rec_send(bvk_stream* s)
{
    bvk_post_flush();
    return bvk_stream_send(s, BVK_BATCH_ID);
}

static bvk_stream** bvk_rec_recent(VkCommandBuffer cb)
{
    bvk_thread* t = bvk_thread_find();
    return t ? &t->recent[(uint32_t)(uintptr_t)cb % BVK_RECENT_RECORDINGS] : NULL;
}

static bvk_stream* bvk_rec_find(VkCommandBuffer cb)
{
    AcquireSRWLockExclusive(&bvk_rec_lock);
    bvk_stream* s = (bvk_stream*)bvk_map_get(&bvk_recordings, (uint32_t)(uintptr_t)cb);
    if (!s)
    {
        if (bvk_rec_nidle != 0)
            s = bvk_rec_idle[--bvk_rec_nidle];
        else if (bvk_grow((void**)&bvk_rec_idle, &bvk_rec_idlecap, bvk_rec_made + 1, sizeof(bvk_stream*), 16u)
                 && (s = (bvk_stream*)calloc(1, sizeof(bvk_stream))) != NULL)
            bvk_rec_made++;
        if (s && (!(s->cap || bvk_stream_grow(s, 65536u)) || !bvk_map_put(&bvk_recordings, (uint32_t)(uintptr_t)cb, s)))
        {
            bvk_rec_idle[bvk_rec_nidle++] = s;
            s = NULL;
        }
        if (s)
        {
            s->len = BVK_BATCH_START;
            s->count = 0;
            s->cb = cb;
        }
    }
    ReleaseSRWLockExclusive(&bvk_rec_lock);

    if (!bvk_thread_find())
        bvk_thread_create();
    bvk_stream** recent = bvk_rec_recent(cb);
    if (s && recent)
        *recent = s;
    return s;
}

// Vulkan makes the caller synchronize a command buffer, so its recording needs no lock. A recording that went to
// another command buffer no longer names this one.
static BVK_INLINE bvk_stream* bvk_rec_stream(VkCommandBuffer cb)
{
    bvk_stream** recent = bvk_rec_recent(cb);
    if (recent && *recent && (*recent)->cb == cb)
        return *recent;
    return bvk_rec_find(cb);
}

static void bvk_rec_begin(bvk_stream* s)
{
    if (!s)
        return;
    s->len = BVK_BATCH_START;
    s->count = 0;
}

static BVK_INLINE unsigned char* bvk_rec_open(bvk_stream* s, uint32_t id)
{
    return s ? bvk_w_u32(s, s->buf + s->len, id) : NULL;
}

static BVK_INLINE void bvk_rec_close(bvk_stream* s, const unsigned char* p)
{
    if (!p)
        return;
    unsigned int end = (unsigned int)(p - s->buf);
    if (end <= BVK_BATCH_LIMIT)
    {
        s->len = end;
        s->count++;
    }
    else
        bvk_stream_add(s, end, bvk_rec_send);
}

static int bvk_rec_end(bvk_stream* s)
{
    if (!s)
        return VK_SUCCESS;
    int r = bvk_rec_send(s);
    AcquireSRWLockExclusive(&bvk_rec_lock);
    bvk_map_del(&bvk_recordings, (uint32_t)(uintptr_t)s->cb);
    s->cb = VK_NULL_HANDLE;
    bvk_rec_idle[bvk_rec_nidle++] = s;
    ReleaseSRWLockExclusive(&bvk_rec_lock);
    return r;
}

#define BVK_GUEST_ID_LIMIT 0x7FFFFFF0u
#define BVK_NO_ENTRY 0xFFFFFFFFu

// The guest picks ids from BVK_GUEST_ID_BASE up so that it can post a creation. The host keeps its ids below.
typedef struct
{
    uint32_t parent;
    uint32_t prev, next;
    uint32_t live;
} bvk_id_entry;

typedef struct
{
    uint32_t device;
    uint32_t head;
} bvk_id_chain;

static SRWLOCK bvk_id_lock = SRWLOCK_INIT;
static bvk_id_entry* bvk_ids;
static uint32_t bvk_id_count, bvk_id_cap;
static uint32_t* bvk_id_free;
static uint32_t bvk_id_nfree, bvk_id_freecap;
static bvk_map bvk_id_chains;

static void bvk_id_unlink(uint32_t idx)
{
    bvk_id_entry* e = &bvk_ids[idx];
    if (e->prev != BVK_NO_ENTRY)
        bvk_ids[e->prev].next = e->next;
    else
    {
        bvk_id_chain* c = (bvk_id_chain*)bvk_map_get(&bvk_id_chains, e->parent);
        if (c)
            c->head = e->next;
    }
    if (e->next != BVK_NO_ENTRY)
        bvk_ids[e->next].prev = e->prev;
    e->live = 0;
    bvk_id_free[bvk_id_nfree++] = idx;
}

static int bvk_id_take(uint32_t parent, uint32_t device, uint32_t n, void* handles, int nsize)
{
    uint32_t key = parent ? parent : device;
    bvk_id_chain* c = NULL;
    AcquireSRWLockExclusive(&bvk_id_lock);
    if (key && n <= BVK_GUEST_ID_LIMIT - bvk_id_count + bvk_id_nfree
        && bvk_grow((void**)&bvk_ids, &bvk_id_cap, bvk_id_count + n, sizeof(bvk_id_entry), 256u)
        && bvk_grow((void**)&bvk_id_free, &bvk_id_freecap, bvk_id_count + n, sizeof(uint32_t), 256u))
    {
        c = (bvk_id_chain*)bvk_map_get(&bvk_id_chains, key);
        if (!c && (c = (bvk_id_chain*)malloc(sizeof(bvk_id_chain))) != NULL)
        {
            c->device = device;
            c->head = BVK_NO_ENTRY;
            if (!bvk_map_put(&bvk_id_chains, key, c))
            {
                free(c);
                c = NULL;
            }
        }
    }
    if (c)
    {
        for (uint32_t k = 0; k < n; k++)
        {
            uint32_t idx = bvk_id_nfree != 0 ? bvk_id_free[--bvk_id_nfree] : bvk_id_count++;
            bvk_id_entry* e = &bvk_ids[idx];
            e->parent = key;
            e->prev = BVK_NO_ENTRY;
            e->next = c->head;
            e->live = 1;
            if (c->head != BVK_NO_ENTRY)
                bvk_ids[c->head].prev = idx;
            c->head = idx;
            bvk_handle_put(handles, k, nsize, BVK_GUEST_ID_BASE + idx);
        }
    }
    ReleaseSRWLockExclusive(&bvk_id_lock);
    return c != NULL;
}

static void bvk_id_release_handles(const void* handles, uint32_t n, int nsize)
{
    if (!handles)
        return;
    AcquireSRWLockExclusive(&bvk_id_lock);
    for (uint32_t k = 0; k < n; k++)
    {
        uint32_t id = bvk_handle_at((const unsigned char*)handles, k, nsize);
        if (id < BVK_GUEST_ID_BASE)
            continue;
        uint32_t idx = id - BVK_GUEST_ID_BASE;
        if (idx < bvk_id_count && bvk_ids[idx].live)
            bvk_id_unlink(idx);
    }
    ReleaseSRWLockExclusive(&bvk_id_lock);
}

static void bvk_id_drop_chain(uint32_t key, bvk_id_chain* c)
{
    for (uint32_t idx = c->head; idx != BVK_NO_ENTRY; idx = bvk_ids[idx].next)
    {
        bvk_ids[idx].live = 0;
        bvk_id_free[bvk_id_nfree++] = idx;
    }
    free(bvk_map_del(&bvk_id_chains, key));
}

static void bvk_id_release_parent(uint32_t parent)
{
    AcquireSRWLockExclusive(&bvk_id_lock);
    bvk_id_chain* c = (bvk_id_chain*)bvk_map_get(&bvk_id_chains, parent);
    if (c)
        bvk_id_drop_chain(parent, c);
    ReleaseSRWLockExclusive(&bvk_id_lock);
}

static void bvk_id_release_device(uint32_t device)
{
    AcquireSRWLockExclusive(&bvk_id_lock);
    for (uint32_t i = 0; i < bvk_id_chains.cap; i++)
    {
        uint32_t key = bvk_id_chains.keys[i];
        bvk_id_chain* c = key ? (bvk_id_chain*)bvk_id_chains.vals[i] : NULL;
        if (!c || c->device != device)
            continue;
        bvk_id_drop_chain(key, c);
        i--;
    }
    ReleaseSRWLockExclusive(&bvk_id_lock);
}

#include "obj/generated/brovvulk_gen.c"

// Vulkan does not fail an allocation that fits the totals of a pool made without FREE_DESCRIPTOR_SET_BIT, except
// for lack of memory, so the guest can post such an allocation.
#define BVK_PLAIN_TYPES ((uint32_t)VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT + 1u)
#define BVK_RAISE_FLOOR 4u

typedef struct
{
    VkDevice device;
    uint32_t counts[BVK_PLAIN_TYPES];
} bvk_layout_rec;

typedef struct
{
    VkDevice device;
    int modelable, modeled;
    uint32_t maxSets, sets;
    uint32_t total[BVK_PLAIN_TYPES];
    uint32_t used[BVK_PLAIN_TYPES];
    uint64_t extra;
} bvk_pool_rec;

static SRWLOCK bvk_desc_lock = SRWLOCK_INIT;
static bvk_map bvk_layouts;
static bvk_map bvk_pools;
static uint64_t bvk_raise_left;
static int bvk_raise_ready;
static int bvk_raise_off = -1;

static uint32_t bvk_add_sat(uint32_t a, uint64_t b)
{
    uint64_t s = (uint64_t)a + b;
    return s > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)s;
}

typedef struct
{
    bvk_pool_rec* pool;
    int known;
    uint64_t need[BVK_PLAIN_TYPES];
} bvk_desc_ask;

static int bvk_desc_fits(const VkDescriptorSetAllocateInfo* info, bvk_desc_ask* ask)
{
    memset(ask, 0, sizeof(*ask));
    AcquireSRWLockShared(&bvk_desc_lock);
    bvk_pool_rec* pool = (bvk_pool_rec*)bvk_map_get(&bvk_pools, (uint32_t)(uintptr_t)info->descriptorPool);
    if (pool && pool->modeled)
    {
        ask->pool = pool;
        ask->known = !info->pNext && info->pSetLayouts;
        for (uint32_t k = 0; ask->known && k < info->descriptorSetCount; k++)
        {
            bvk_layout_rec* layout = (bvk_layout_rec*)bvk_map_get(&bvk_layouts, (uint32_t)(uintptr_t)info->pSetLayouts[k]);
            if (!layout)
                ask->known = 0;
            else
                for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
                    ask->need[t] += layout->counts[t];
        }
    }
    ReleaseSRWLockShared(&bvk_desc_lock);

    int fits = ask->known && (uint64_t)pool->sets + info->descriptorSetCount <= pool->maxSets;
    for (uint32_t t = 0; fits && t < BVK_PLAIN_TYPES; t++)
        fits = (uint64_t)pool->used[t] + ask->need[t] <= pool->total[t];
    return fits;
}

// Vulkan makes the caller synchronize access to the pool, so this needs no lock.
static void bvk_desc_charge(const VkDescriptorSetAllocateInfo* info, const bvk_desc_ask* ask)
{
    bvk_pool_rec* pool = ask->pool;
    if (!pool)
        return;
    pool->modeled = ask->known;
    pool->sets = bvk_add_sat(pool->sets, info->descriptorSetCount);
    for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
        pool->used[t] = bvk_add_sat(pool->used[t], ask->need[t]);
}

static int bvk_raise_disabled(void)
{
    return bvk_post_disabled() || bvk_env_flag("BROVVULK_NO_POOL_RAISE", &bvk_raise_off);
}

static void bvk_raise_init(void)
{
    if (bvk_raise_ready)
        return;
    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof(ms);
    bvk_raise_left = GlobalMemoryStatusEx(&ms) ? (ms.ullTotalPhys >> 20) * 16u : 0;
    bvk_raise_ready = 1;
}

static uint64_t bvk_desc_extra(const bvk_pool_rec* pool, const uint32_t* count, uint64_t sets, uint64_t limit)
{
    uint64_t extra = 0;
    for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
    {
        uint64_t want = sets * count[t];
        if (want <= pool->total[t])
            continue;
        if (want - pool->total[t] > limit - extra)
            return limit + 1;
        extra += want - pool->total[t];
    }
    return extra;
}

// Vulkan allows an allocation past the pool totals to succeed, so the driver gets totals raised to one set count for
// every type in use. A type sized under one per set gets BVK_RAISE_FLOOR per set for layouts made after the pool.
static uint64_t bvk_desc_raise(VkDevice device, bvk_pool_rec* pool)
{
    uint32_t count[BVK_PLAIN_TYPES] = { 0 };
    for (uint32_t i = 0; i < bvk_layouts.cap; i++)
    {
        bvk_layout_rec* layout = bvk_layouts.keys[i] ? (bvk_layout_rec*)bvk_layouts.vals[i] : NULL;
        for (uint32_t t = 0; layout && layout->device == device && t < BVK_PLAIN_TYPES; t++)
            if (layout->counts[t] > count[t])
                count[t] = layout->counts[t];
    }

    uint64_t have = pool->maxSets;
    for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
    {
        if (!pool->total[t])
            count[t] = 0;
        else if (count[t] && count[t] < BVK_RAISE_FLOOR && pool->total[t] < pool->maxSets)
            count[t] = BVK_RAISE_FLOOR;
        if (count[t] && pool->total[t] / count[t] < have)
            have = pool->total[t] / count[t];
    }

    bvk_raise_init();
    uint64_t lo = have, hi = pool->maxSets;
    while (lo < hi)
    {
        uint64_t mid = lo + (hi - lo + 1) / 2;
        if (bvk_desc_extra(pool, count, mid, bvk_raise_left) <= bvk_raise_left)
            lo = mid;
        else
            hi = mid - 1;
    }
    if (lo <= have)
        return 0;

    uint64_t extra = bvk_desc_extra(pool, count, lo, bvk_raise_left);
    for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
        if (lo * count[t] > pool->total[t])
            pool->total[t] = lo * count[t] > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)(lo * count[t]);
    bvk_raise_left -= extra;
    return extra;
}

static void bvk_desc_drop_device(VkDevice device)
{
    AcquireSRWLockExclusive(&bvk_desc_lock);
    for (uint32_t i = 0; i < bvk_pools.cap; i++)
    {
        uint32_t key = bvk_pools.keys[i];
        bvk_pool_rec* pool = key ? (bvk_pool_rec*)bvk_pools.vals[i] : NULL;
        if (!pool || pool->device != device)
            continue;
        bvk_map_del(&bvk_pools, key);
        bvk_raise_left += pool->extra;
        free(pool);
        i--;
    }
    for (uint32_t i = 0; i < bvk_layouts.cap; i++)
    {
        uint32_t key = bvk_layouts.keys[i];
        bvk_layout_rec* layout = key ? (bvk_layout_rec*)bvk_layouts.vals[i] : NULL;
        if (!layout || layout->device != device)
            continue;
        free(bvk_map_del(&bvk_layouts, key));
        i--;
    }
    ReleaseSRWLockExclusive(&bvk_desc_lock);
}

VKAPI_ATTR VkResult VKAPI_CALL vkCreateDescriptorSetLayout(VkDevice device, const VkDescriptorSetLayoutCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator, VkDescriptorSetLayout *pSetLayout)
{
    VkResult r = bvk_gen_vkCreateDescriptorSetLayout(device, pCreateInfo, pAllocator, pSetLayout);
    if (r < 0 || !pCreateInfo || !pSetLayout || pCreateInfo->pNext || pCreateInfo->flags)
        return r;

    bvk_layout_rec* layout = (bvk_layout_rec*)calloc(1, sizeof(bvk_layout_rec));
    if (!layout)
        return r;
    layout->device = device;
    for (uint32_t i = 0; i < pCreateInfo->bindingCount && pCreateInfo->pBindings; i++)
    {
        const VkDescriptorSetLayoutBinding* b = &pCreateInfo->pBindings[i];
        if ((uint32_t)b->descriptorType >= BVK_PLAIN_TYPES)
        {
            free(layout);
            return r;
        }
        layout->counts[b->descriptorType] = bvk_add_sat(layout->counts[b->descriptorType], b->descriptorCount);
    }

    AcquireSRWLockExclusive(&bvk_desc_lock);
    if (!bvk_map_put(&bvk_layouts, (uint32_t)(uintptr_t)*pSetLayout, layout))
        free(layout);
    ReleaseSRWLockExclusive(&bvk_desc_lock);
    return r;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyDescriptorSetLayout(VkDevice device, VkDescriptorSetLayout descriptorSetLayout, const VkAllocationCallbacks *pAllocator)
{
    bvk_gen_vkDestroyDescriptorSetLayout(device, descriptorSetLayout, pAllocator);
    AcquireSRWLockExclusive(&bvk_desc_lock);
    free(bvk_map_del(&bvk_layouts, (uint32_t)(uintptr_t)descriptorSetLayout));
    ReleaseSRWLockExclusive(&bvk_desc_lock);
}

// Vulkan lets a set allocation try more than its pool names. A driver can count a mutable descriptor once for each type that the pool leaves open.
static VkResult bvk_create_pool_of_one_type(VkDevice device, const VkDescriptorPoolCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator, VkDescriptorPool *pDescriptorPool)
{
    static const VkDescriptorType named = VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE;
    int open = 0;
    if (!(pCreateInfo->flags & VK_DESCRIPTOR_POOL_CREATE_UPDATE_AFTER_BIND_BIT) || !pCreateInfo->pPoolSizes)
        return VK_ERROR_FRAGMENTATION;
    for (const VkBaseInStructure* s = (const VkBaseInStructure*)pCreateInfo->pNext; s; s = s->pNext)
        if (s->sType == VK_STRUCTURE_TYPE_MUTABLE_DESCRIPTOR_TYPE_CREATE_INFO_EXT)
            return VK_ERROR_FRAGMENTATION;

    VkMutableDescriptorTypeListEXT* lists = (VkMutableDescriptorTypeListEXT*)calloc(pCreateInfo->poolSizeCount ? pCreateInfo->poolSizeCount : 1, sizeof(*lists));
    if (!lists)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    for (uint32_t i = 0; i < pCreateInfo->poolSizeCount; i++)
        if (pCreateInfo->pPoolSizes[i].type == VK_DESCRIPTOR_TYPE_MUTABLE_EXT)
        {
            lists[i].descriptorTypeCount = 1;
            lists[i].pDescriptorTypes = &named;
            open = 1;
        }

    VkResult r = VK_ERROR_FRAGMENTATION;
    if (open)
    {
        VkMutableDescriptorTypeCreateInfoEXT types = { VK_STRUCTURE_TYPE_MUTABLE_DESCRIPTOR_TYPE_CREATE_INFO_EXT, pCreateInfo->pNext, pCreateInfo->poolSizeCount, lists };
        VkDescriptorPoolCreateInfo info = *pCreateInfo;
        info.pNext = &types;
        r = bvk_gen_vkCreateDescriptorPool(device, &info, pAllocator, pDescriptorPool);
    }
    free(lists);
    return r;
}

VKAPI_ATTR VkResult VKAPI_CALL vkCreateDescriptorPool(VkDevice device, const VkDescriptorPoolCreateInfo *pCreateInfo, const VkAllocationCallbacks *pAllocator, VkDescriptorPool *pDescriptorPool)
{
    bvk_pool_rec* pool = pCreateInfo && pDescriptorPool ? (bvk_pool_rec*)calloc(1, sizeof(bvk_pool_rec)) : NULL;
    if (!pool)
        return bvk_gen_vkCreateDescriptorPool(device, pCreateInfo, pAllocator, pDescriptorPool);
    pool->device = device;
    pool->maxSets = pCreateInfo->maxSets;
    pool->modelable = pCreateInfo->flags == 0 && !pCreateInfo->pNext;
    for (uint32_t i = 0; pool->modelable && i < pCreateInfo->poolSizeCount && pCreateInfo->pPoolSizes; i++)
    {
        const VkDescriptorPoolSize* s = &pCreateInfo->pPoolSizes[i];
        if ((uint32_t)s->type >= BVK_PLAIN_TYPES)
            pool->modelable = 0;
        else
            pool->total[s->type] = bvk_add_sat(pool->total[s->type], s->descriptorCount);
    }
    pool->modeled = pool->modelable;

    uint32_t asked[BVK_PLAIN_TYPES];
    memcpy(asked, pool->total, sizeof(asked));
    AcquireSRWLockExclusive(&bvk_desc_lock);
    int slot = bvk_map_reserve(&bvk_pools);
    if (slot && pool->modelable && !bvk_raise_disabled())
        pool->extra = bvk_desc_raise(device, pool);
    ReleaseSRWLockExclusive(&bvk_desc_lock);

    VkResult r = VK_ERROR_OUT_OF_HOST_MEMORY;
    if (pool->extra)
    {
        VkDescriptorPoolSize sizes[BVK_PLAIN_TYPES];
        uint32_t n = 0;
        for (uint32_t t = 0; t < BVK_PLAIN_TYPES; t++)
            if (pool->total[t])
            {
                sizes[n].type = (VkDescriptorType)t;
                sizes[n++].descriptorCount = pool->total[t];
            }
        VkDescriptorPoolCreateInfo raised = *pCreateInfo;
        raised.poolSizeCount = n;
        raised.pPoolSizes = sizes;
        r = bvk_gen_vkCreateDescriptorPool(device, &raised, pAllocator, pDescriptorPool);
        if (r < 0)
        {
            AcquireSRWLockExclusive(&bvk_desc_lock);
            bvk_raise_left += pool->extra;
            ReleaseSRWLockExclusive(&bvk_desc_lock);
            pool->extra = 0;
            memcpy(pool->total, asked, sizeof(asked));
        }
    }
    if (!pool->extra)
        r = bvk_gen_vkCreateDescriptorPool(device, pCreateInfo, pAllocator, pDescriptorPool);
    if (r == VK_ERROR_FRAGMENTATION)
        r = bvk_create_pool_of_one_type(device, pCreateInfo, pAllocator, pDescriptorPool);

    AcquireSRWLockExclusive(&bvk_desc_lock);
    if (slot && r >= 0 && bvk_map_put_reserved(&bvk_pools, (uint32_t)(uintptr_t)*pDescriptorPool, pool))
        pool = NULL;
    else
    {
        if (slot)
            bvk_map_unreserve(&bvk_pools);
        bvk_raise_left += pool->extra;
    }
    ReleaseSRWLockExclusive(&bvk_desc_lock);
    free(pool);
    return r;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyDescriptorPool(VkDevice device, VkDescriptorPool descriptorPool, const VkAllocationCallbacks *pAllocator)
{
    bvk_gen_vkDestroyDescriptorPool(device, descriptorPool, pAllocator);
    AcquireSRWLockExclusive(&bvk_desc_lock);
    bvk_pool_rec* pool = (bvk_pool_rec*)bvk_map_del(&bvk_pools, (uint32_t)(uintptr_t)descriptorPool);
    if (pool)
        bvk_raise_left += pool->extra;
    ReleaseSRWLockExclusive(&bvk_desc_lock);
    free(pool);
}

VKAPI_ATTR VkResult VKAPI_CALL vkResetDescriptorPool(VkDevice device, VkDescriptorPool descriptorPool, VkDescriptorPoolResetFlags flags)
{
    VkResult r = bvk_gen_vkResetDescriptorPool(device, descriptorPool, flags);
    if (r < 0)
        return r;

    AcquireSRWLockShared(&bvk_desc_lock);
    bvk_pool_rec* pool = (bvk_pool_rec*)bvk_map_get(&bvk_pools, (uint32_t)(uintptr_t)descriptorPool);
    if (pool)
    {
        pool->sets = 0;
        memset(pool->used, 0, sizeof(pool->used));
        pool->modeled = pool->modelable;
    }
    ReleaseSRWLockShared(&bvk_desc_lock);
    return r;
}

VKAPI_ATTR VkResult VKAPI_CALL vkAllocateDescriptorSets(VkDevice device, const VkDescriptorSetAllocateInfo *pAllocateInfo, VkDescriptorSet *pDescriptorSets)
{
    bvk_desc_ask ask;
    int fits = pAllocateInfo && bvk_desc_fits(pAllocateInfo, &ask);
    // Some drivers go on past maxSets, and each set would then wait for the host. Vulkan 1.1 lets a full pool refuse.
    if (!fits && pAllocateInfo && pDescriptorSets && ask.known && ask.pool->sets != 0
        && (uint64_t)ask.pool->sets + pAllocateInfo->descriptorSetCount > ask.pool->maxSets)
    {
        for (uint32_t k = 0; k < pAllocateInfo->descriptorSetCount; k++)
            pDescriptorSets[k] = VK_NULL_HANDLE;
        return VK_ERROR_OUT_OF_POOL_MEMORY;
    }
    int posted = fits && !bvk_post_disabled();
    VkResult r = bvk_gen_vkAllocateDescriptorSets(device, pAllocateInfo, pDescriptorSets, posted);
    if (r >= 0 && pAllocateInfo)
        bvk_desc_charge(pAllocateInfo, &ask);
    return r;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyDevice(VkDevice device, const VkAllocationCallbacks *pAllocator)
{
    bvk_gen_vkDestroyDevice(device, pAllocator);
    bvk_desc_drop_device(device);
}

typedef struct
{
    VkDescriptorUpdateTemplateEntry* entries;
    uint32_t entryCount;
    size_t packedBytes;
    VkDescriptorUpdateTemplateType templateType;
    VkPipelineBindPoint pipelineBindPoint;
    VkPipelineLayout pipelineLayout;
    uint32_t set;
} BvkTemplate;

static size_t bvk_descriptor_size(VkDescriptorType type)
{
    switch (type)
    {
    case VK_DESCRIPTOR_TYPE_SAMPLER:
    case VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER:
    case VK_DESCRIPTOR_TYPE_SAMPLED_IMAGE:
    case VK_DESCRIPTOR_TYPE_STORAGE_IMAGE:
    case VK_DESCRIPTOR_TYPE_INPUT_ATTACHMENT:
        return sizeof(VkDescriptorImageInfo);
    case VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER:
    case VK_DESCRIPTOR_TYPE_STORAGE_BUFFER:
    case VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC:
    case VK_DESCRIPTOR_TYPE_STORAGE_BUFFER_DYNAMIC:
        return sizeof(VkDescriptorBufferInfo);
    case VK_DESCRIPTOR_TYPE_UNIFORM_TEXEL_BUFFER:
    case VK_DESCRIPTOR_TYPE_STORAGE_TEXEL_BUFFER:
        return sizeof(VkBufferView);
    default:
        return 0;
    }
}

static BVK_INLINE int bvk_entry_packed(const VkDescriptorUpdateTemplateEntry* e, size_t elem)
{
    return e->stride == elem || e->descriptorCount <= 1;
}

VKAPI_ATTR VkResult VKAPI_CALL vkCreateDescriptorUpdateTemplate(
    VkDevice device, const VkDescriptorUpdateTemplateCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkDescriptorUpdateTemplate* pDescriptorUpdateTemplate)
{
    (void)device; (void)pAllocator;
    if (!pCreateInfo || !pDescriptorUpdateTemplate)
        return VK_ERROR_INITIALIZATION_FAILED;
    BvkTemplate* t = (BvkTemplate*)calloc(1, sizeof(BvkTemplate));
    if (!t)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    size_t bytes = pCreateInfo->descriptorUpdateEntryCount * sizeof(VkDescriptorUpdateTemplateEntry);
    t->entries = (VkDescriptorUpdateTemplateEntry*)malloc(bytes ? bytes : 1);
    if (!t->entries)
    {
        free(t);
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    }
    for (uint32_t i = 0; i < pCreateInfo->descriptorUpdateEntryCount; i++)
    {
        const VkDescriptorUpdateTemplateEntry* e = &pCreateInfo->pDescriptorUpdateEntries[i];
        size_t elem = bvk_descriptor_size(e->descriptorType);
        if (!elem)
            continue;
        if (!bvk_entry_packed(e, elem))
            t->packedBytes += e->descriptorCount * elem;
        t->entries[t->entryCount++] = *e;
    }
    t->templateType = pCreateInfo->templateType;
    t->pipelineBindPoint = pCreateInfo->pipelineBindPoint;
    t->pipelineLayout = pCreateInfo->pipelineLayout;
    t->set = pCreateInfo->set;
    *pDescriptorUpdateTemplate = (VkDescriptorUpdateTemplate)(uintptr_t)t;
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyDescriptorUpdateTemplate(
    VkDevice device, VkDescriptorUpdateTemplate descriptorUpdateTemplate, const VkAllocationCallbacks* pAllocator)
{
    (void)device; (void)pAllocator;
    BvkTemplate* t = (BvkTemplate*)(uintptr_t)descriptorUpdateTemplate;
    if (!t)
        return;
    free(t->entries);
    free(t);
}

// packed holds packedBytes.
static unsigned char* bvk_w_template(
    bvk_stream* s, unsigned char* p, const BvkTemplate* t, const void* pData, VkDescriptorSet descriptorSet, unsigned char* packed)
{
    if (!(p = bvk_need(s, p, 8)))
        return NULL;
    p = bvk_put_u32(p, t->entryCount);
    p = bvk_put_u32(p, t->entryCount);
    for (uint32_t i = 0; p && i < t->entryCount; i++)
    {
        const VkDescriptorUpdateTemplateEntry* e = &t->entries[i];
        const unsigned char* src = (const unsigned char*)pData + e->offset;
        size_t elem = bvk_descriptor_size(e->descriptorType);
        if (!bvk_entry_packed(e, elem))
        {
            for (uint32_t k = 0; k < e->descriptorCount; k++)
                memcpy(packed + k * elem, src + (size_t)k * e->stride, elem);
            src = packed;
            packed += e->descriptorCount * elem;
        }
        VkWriteDescriptorSet w = { VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET };
        w.dstSet = descriptorSet;
        w.dstBinding = e->dstBinding;
        w.dstArrayElement = e->dstArrayElement;
        w.descriptorCount = e->descriptorCount;
        w.descriptorType = e->descriptorType;
        w.pImageInfo = (const VkDescriptorImageInfo*)src;
        w.pBufferInfo = (const VkDescriptorBufferInfo*)src;
        w.pTexelBufferView = (const VkBufferView*)src;
        p = bvk_ser_VkWriteDescriptorSet(s, p, (const unsigned char*)&w);
    }
    return p;
}

static unsigned char* bvk_w_template_update(
    bvk_stream* s, unsigned char* p, VkDevice device, const BvkTemplate* t, const void* pData, VkDescriptorSet descriptorSet, unsigned char* packed)
{
    p = p ? bvk_w_u32(s, p, (uint32_t)(uintptr_t)device) : NULL;
    p = p ? bvk_w_template(s, p, t, pData, descriptorSet, packed) : NULL;
    if (!p || !(p = bvk_need(s, p, 8)))
        return NULL;
    p = bvk_put_u32(p, 0);
    return bvk_put_u32(p, 0);
}

VKAPI_ATTR void VKAPI_CALL vkUpdateDescriptorSetWithTemplate(
    VkDevice device, VkDescriptorSet descriptorSet, VkDescriptorUpdateTemplate descriptorUpdateTemplate, const void* pData)
{
    BvkTemplate* t = (BvkTemplate*)(uintptr_t)descriptorUpdateTemplate;
    if (!t || t->templateType != VK_DESCRIPTOR_UPDATE_TEMPLATE_TYPE_DESCRIPTOR_SET || !pData || !t->entryCount)
        return;
    unsigned char* packed = t->packedBytes ? (unsigned char*)malloc(t->packedBytes) : NULL;
    if (t->packedBytes && !packed)
        return;
    unsigned char* p = bvk_post_open(BVK_vkUpdateDescriptorSets);
    if (!p || !bvk_post_close(bvk_w_template_update(&bvk_posted, p, device, t, pData, descriptorSet, packed)))
    {
        unsigned char out[32];
        unsigned int outLen = 0;
        bvk_rq_reset();
        bvk_stream* rq = bvk_rq_built();
        if (rq)
            bvk_rq_close(bvk_w_template_update(rq, rq->buf + BVK_HDR, device, t, pData, descriptorSet, packed));
        bvk_rq_send(BVK_vkUpdateDescriptorSets, out, sizeof(out), &outLen);
    }
    free(packed);
}

VKAPI_ATTR void VKAPI_CALL vkCmdPushDescriptorSetWithTemplate(
    VkCommandBuffer commandBuffer, VkDescriptorUpdateTemplate descriptorUpdateTemplate,
    VkPipelineLayout layout, uint32_t set, const void* pData)
{
    BvkTemplate* t = (BvkTemplate*)(uintptr_t)descriptorUpdateTemplate;
    if (!t || t->templateType != VK_DESCRIPTOR_UPDATE_TEMPLATE_TYPE_PUSH_DESCRIPTORS || !pData || !t->entryCount)
        return;
    unsigned char* packed = t->packedBytes ? (unsigned char*)malloc(t->packedBytes) : NULL;
    if (t->packedBytes && !packed)
        return;
    bvk_stream* s = bvk_rec_stream(commandBuffer);
    unsigned char* p = bvk_rec_open(s, BVK_vkCmdPushDescriptorSet);
    if (p && (p = bvk_need(s, p, 16)) != NULL)
    {
        p = bvk_put_u32(p, (uint32_t)(uintptr_t)commandBuffer);
        p = bvk_put_u32(p, (uint32_t)t->pipelineBindPoint);
        p = bvk_put_u32(p, (uint32_t)(uintptr_t)(layout ? layout : t->pipelineLayout));
        p = bvk_put_u32(p, set);
        bvk_rec_close(s, bvk_w_template(s, p, t, pData, VK_NULL_HANDLE, packed));
    }
    free(packed);
}

VKAPI_ATTR void VKAPI_CALL vkCmdPushDescriptorSetWithTemplate2(
    VkCommandBuffer commandBuffer, const VkPushDescriptorSetWithTemplateInfo* pInfo)
{
    if (!pInfo)
        return;
    vkCmdPushDescriptorSetWithTemplate(commandBuffer, pInfo->descriptorUpdateTemplate,
                                       pInfo->layout, pInfo->set, pInfo->pData);
}

typedef struct
{
    uint64_t objectHandle;
    uint64_t value;
    uint32_t objectType;
} BvkPrivateEntry;

typedef struct
{
    SRWLOCK lock;
    BvkPrivateEntry* entries;
    uint32_t count;
    uint32_t cap;
} BvkPrivateSlot;

VKAPI_ATTR VkResult VKAPI_CALL vkCreatePrivateDataSlot(
    VkDevice device, const VkPrivateDataSlotCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkPrivateDataSlot* pPrivateDataSlot)
{
    (void)device; (void)pCreateInfo; (void)pAllocator;
    if (!pPrivateDataSlot)
        return VK_ERROR_INITIALIZATION_FAILED;
    BvkPrivateSlot* s = (BvkPrivateSlot*)calloc(1, sizeof(BvkPrivateSlot));
    if (!s)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    InitializeSRWLock(&s->lock);
    *pPrivateDataSlot = (VkPrivateDataSlot)(uintptr_t)s;
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyPrivateDataSlot(
    VkDevice device, VkPrivateDataSlot privateDataSlot, const VkAllocationCallbacks* pAllocator)
{
    (void)device; (void)pAllocator;
    BvkPrivateSlot* s = (BvkPrivateSlot*)(uintptr_t)privateDataSlot;
    if (!s)
        return;
    free(s->entries);
    free(s);
}

VKAPI_ATTR VkResult VKAPI_CALL vkSetPrivateData(
    VkDevice device, VkObjectType objectType, uint64_t objectHandle,
    VkPrivateDataSlot privateDataSlot, uint64_t data)
{
    (void)device;
    BvkPrivateSlot* s = (BvkPrivateSlot*)(uintptr_t)privateDataSlot;
    if (!s)
        return VK_ERROR_INITIALIZATION_FAILED;
    AcquireSRWLockExclusive(&s->lock);
    for (uint32_t i = 0; i < s->count; i++)
        if (s->entries[i].objectHandle == objectHandle && s->entries[i].objectType == (uint32_t)objectType)
        {
            s->entries[i].value = data;
            ReleaseSRWLockExclusive(&s->lock);
            return VK_SUCCESS;
        }
    if (s->count == s->cap)
    {
        uint32_t ncap = s->cap ? s->cap * 2 : 16;
        BvkPrivateEntry* ne = (BvkPrivateEntry*)realloc(s->entries, ncap * sizeof(BvkPrivateEntry));
        if (!ne)
        {
            ReleaseSRWLockExclusive(&s->lock);
            return VK_ERROR_OUT_OF_HOST_MEMORY;
        }
        s->entries = ne;
        s->cap = ncap;
    }
    s->entries[s->count].objectHandle = objectHandle;
    s->entries[s->count].objectType = (uint32_t)objectType;
    s->entries[s->count].value = data;
    s->count++;
    ReleaseSRWLockExclusive(&s->lock);
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL vkGetPrivateData(
    VkDevice device, VkObjectType objectType, uint64_t objectHandle,
    VkPrivateDataSlot privateDataSlot, uint64_t* pData)
{
    (void)device;
    BvkPrivateSlot* s = (BvkPrivateSlot*)(uintptr_t)privateDataSlot;
    if (!pData)
        return;
    *pData = 0;
    if (!s)
        return;
    AcquireSRWLockShared(&s->lock);
    for (uint32_t i = 0; i < s->count; i++)
        if (s->entries[i].objectHandle == objectHandle && s->entries[i].objectType == (uint32_t)objectType)
        {
            *pData = s->entries[i].value;
            break;
        }
    ReleaseSRWLockShared(&s->lock);
}

// VK_EXT_debug_utils does not require host driver support.
typedef struct BvkMessenger
{
    struct BvkMessenger* next;
    VkInstance instance;
    VkDebugUtilsMessageSeverityFlagsEXT severity;
    VkDebugUtilsMessageTypeFlagsEXT types;
    PFN_vkDebugUtilsMessengerCallbackEXT callback;
    void* userData;
} BvkMessenger;

static SRWLOCK bvk_messenger_lock = SRWLOCK_INIT;
static BvkMessenger* bvk_messengers;

VKAPI_ATTR VkResult VKAPI_CALL vkCreateDebugUtilsMessengerEXT(
    VkInstance instance, const VkDebugUtilsMessengerCreateInfoEXT* pCreateInfo,
    const VkAllocationCallbacks* pAllocator, VkDebugUtilsMessengerEXT* pMessenger)
{
    (void)pAllocator;
    if (!pCreateInfo || !pCreateInfo->pfnUserCallback || !pMessenger)
        return VK_ERROR_INITIALIZATION_FAILED;
    BvkMessenger* m = (BvkMessenger*)calloc(1, sizeof(BvkMessenger));
    if (!m)
        return VK_ERROR_OUT_OF_HOST_MEMORY;
    m->instance = instance;
    m->severity = pCreateInfo->messageSeverity;
    m->types = pCreateInfo->messageType;
    m->callback = pCreateInfo->pfnUserCallback;
    m->userData = pCreateInfo->pUserData;
    AcquireSRWLockExclusive(&bvk_messenger_lock);
    m->next = bvk_messengers;
    bvk_messengers = m;
    ReleaseSRWLockExclusive(&bvk_messenger_lock);
    *pMessenger = (VkDebugUtilsMessengerEXT)(uintptr_t)m;
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL vkDestroyDebugUtilsMessengerEXT(
    VkInstance instance, VkDebugUtilsMessengerEXT messenger, const VkAllocationCallbacks* pAllocator)
{
    (void)instance; (void)pAllocator;
    BvkMessenger* m = (BvkMessenger*)(uintptr_t)messenger;
    if (!m)
        return;
    AcquireSRWLockExclusive(&bvk_messenger_lock);
    for (BvkMessenger** link = &bvk_messengers; *link; link = &(*link)->next)
        if (*link == m)
        {
            *link = m->next;
            free(m);
            break;
        }
    ReleaseSRWLockExclusive(&bvk_messenger_lock);
}

VKAPI_ATTR void VKAPI_CALL vkSubmitDebugUtilsMessageEXT(
    VkInstance instance, VkDebugUtilsMessageSeverityFlagBitsEXT messageSeverity,
    VkDebugUtilsMessageTypeFlagsEXT messageTypes, const VkDebugUtilsMessengerCallbackDataEXT* pCallbackData)
{
    AcquireSRWLockShared(&bvk_messenger_lock);
    for (BvkMessenger* m = bvk_messengers; m; m = m->next)
        if (m->instance == instance && (m->severity & messageSeverity) && (m->types & messageTypes))
            m->callback(messageSeverity, messageTypes, pCallbackData, m->userData);
    ReleaseSRWLockShared(&bvk_messenger_lock);
}

VKAPI_ATTR VkResult VKAPI_CALL vkSetDebugUtilsObjectNameEXT(
    VkDevice device, const VkDebugUtilsObjectNameInfoEXT* pNameInfo)
{
    (void)device; (void)pNameInfo;
    return VK_SUCCESS;
}

VKAPI_ATTR VkResult VKAPI_CALL vkSetDebugUtilsObjectTagEXT(
    VkDevice device, const VkDebugUtilsObjectTagInfoEXT* pTagInfo)
{
    (void)device; (void)pTagInfo;
    return VK_SUCCESS;
}

VKAPI_ATTR void VKAPI_CALL vkQueueBeginDebugUtilsLabelEXT(VkQueue queue, const VkDebugUtilsLabelEXT* pLabelInfo)
{
    (void)queue; (void)pLabelInfo;
}

VKAPI_ATTR void VKAPI_CALL vkQueueEndDebugUtilsLabelEXT(VkQueue queue)
{
    (void)queue;
}

VKAPI_ATTR void VKAPI_CALL vkQueueInsertDebugUtilsLabelEXT(VkQueue queue, const VkDebugUtilsLabelEXT* pLabelInfo)
{
    (void)queue; (void)pLabelInfo;
}

VKAPI_ATTR void VKAPI_CALL vkCmdBeginDebugUtilsLabelEXT(VkCommandBuffer commandBuffer, const VkDebugUtilsLabelEXT* pLabelInfo)
{
    (void)commandBuffer; (void)pLabelInfo;
}

VKAPI_ATTR void VKAPI_CALL vkCmdEndDebugUtilsLabelEXT(VkCommandBuffer commandBuffer)
{
    (void)commandBuffer;
}

VKAPI_ATTR void VKAPI_CALL vkCmdInsertDebugUtilsLabelEXT(VkCommandBuffer commandBuffer, const VkDebugUtilsLabelEXT* pLabelInfo)
{
    (void)commandBuffer; (void)pLabelInfo;
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetInstanceProcAddr(VkInstance instance, const char* pName)
{
    (void)instance;
    if (!pName)
        return NULL;

#define M(n)                                        \
    if (strcmp(pName, #n) == 0)                      \
    return (PFN_vkVoidFunction)n

#include "obj/generated/brovvulk_gen_procs.inc"
#undef M

    return NULL;
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL vkGetDeviceProcAddr(VkDevice device, const char* pName)
{
    (void)device;
    return vkGetInstanceProcAddr(VK_NULL_HANDLE, pName);
}
