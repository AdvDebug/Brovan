/* Included at the end of qemu/include/qemu/atomic.h, for every compiler. Unicorn defines the barriers empty. */
#ifndef BROVAN_ATOMIC_H
#define BROVAN_ATOMIC_H

#undef barrier
#undef smp_mb
#undef smp_wmb
#undef smp_rmb

#ifndef _MSC_VER

#define barrier() __asm__ __volatile__("" ::: "memory")
#define smp_mb() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#if defined(__x86_64__) || defined(__i386__)
#define smp_wmb() barrier()
#define smp_rmb() barrier()
#else
#define smp_wmb() __atomic_thread_fence(__ATOMIC_RELEASE)
#define smp_rmb() __atomic_thread_fence(__ATOMIC_ACQUIRE)
#endif
#define brov_cpu_relax() cpu_relax()

#ifndef atomic_rcu_read__nocheck
#define atomic_rcu_read__nocheck(ptr, valptr) __atomic_load(ptr, valptr, __ATOMIC_ACQUIRE)
#endif

#else /* _MSC_VER */

#ifndef _M_X64
#error "The engine builds with MSVC for x86-64 hosts only."
#endif

#include <intrin.h>
#include <stdint.h>

#define barrier() _ReadWriteBarrier()
#define smp_mb() __faststorefence()
#define smp_wmb() _ReadWriteBarrier()
#define smp_rmb() _ReadWriteBarrier()
/* The cpu_relax of qemu/processor.h has no pause for MSVC. */
#define brov_cpu_relax() _mm_pause()

/* Under /volatile:ms, the x64 default, a volatile read acquires and a volatile write releases. */
#undef atomic_read
#undef atomic_set
#undef atomic_rcu_read
#undef atomic_rcu_set
#define atomic_read(ptr) (*(volatile __typeof__(*(ptr)) *)(ptr))
#define atomic_set(ptr, i) ((void)(*(volatile __typeof__(*(ptr)) *)(ptr) = (i)))
#define atomic_rcu_read(ptr) atomic_read(ptr)
#define atomic_rcu_set(ptr, i) atomic_set(ptr, i)

/* Each macro below uses the interlocked intrinsic of the operand's width. A size other than 1, 2, 4 or 8 does not
 * compile. The intrinsics take the exchange value before the comparand. Each returns the old value, as the gcc
 * builtins do. */

#define BROV_MSVC_SIZE(ptr)                                                                                   \
    (sizeof(char[(sizeof(*(ptr)) == 1 || sizeof(*(ptr)) == 2 || sizeof(*(ptr)) == 4 || sizeof(*(ptr)) == 8) ? 1 \
                                                                                                         : -1]) * \
         0 +                                                                                                  \
     sizeof(*(ptr)))

#define BROV_MSVC_ARG(v) ((uint64_t)(uintptr_t)(v))

static __forceinline uint64_t brov_msvc_cmpxchg(volatile void *p, uint64_t old, uint64_t val, size_t size)
{
    switch (size) {
    case 1:
        return (uint8_t)_InterlockedCompareExchange8((volatile char *)p, (char)val, (char)old);
    case 2:
        return (uint16_t)_InterlockedCompareExchange16((volatile short *)p, (short)val, (short)old);
    case 4:
        return (uint32_t)_InterlockedCompareExchange((volatile long *)p, (long)val, (long)old);
    default:
        return (uint64_t)_InterlockedCompareExchange64((volatile __int64 *)p, (__int64)val, (__int64)old);
    }
}

static __forceinline uint64_t brov_msvc_xchg(volatile void *p, uint64_t val, size_t size)
{
    switch (size) {
    case 1:
        return (uint8_t)_InterlockedExchange8((volatile char *)p, (char)val);
    case 2:
        return (uint16_t)_InterlockedExchange16((volatile short *)p, (short)val);
    case 4:
        return (uint32_t)_InterlockedExchange((volatile long *)p, (long)val);
    default:
        return (uint64_t)_InterlockedExchange64((volatile __int64 *)p, (__int64)val);
    }
}

static __forceinline uint64_t brov_msvc_fetch_add(volatile void *p, uint64_t val, size_t size)
{
    switch (size) {
    case 1:
        return (uint8_t)_InterlockedExchangeAdd8((volatile char *)p, (char)val);
    case 2:
        return (uint16_t)_InterlockedExchangeAdd16((volatile short *)p, (short)val);
    case 4:
        return (uint32_t)_InterlockedExchangeAdd((volatile long *)p, (long)val);
    default:
        return (uint64_t)_InterlockedExchangeAdd64((volatile __int64 *)p, (__int64)val);
    }
}

#define BROV_MSVC_BITOP(name, op)                                                                             \
    static __forceinline uint64_t brov_msvc_fetch_##name(volatile void *p, uint64_t val, size_t size)         \
    {                                                                                                         \
        switch (size) {                                                                                       \
        case 1:                                                                                               \
            return (uint8_t)_Interlocked##op##8((volatile char *)p, (char)val);                               \
        case 2:                                                                                               \
            return (uint16_t)_Interlocked##op##16((volatile short *)p, (short)val);                           \
        case 4:                                                                                               \
            return (uint32_t)_Interlocked##op((volatile long *)p, (long)val);                                 \
        default:                                                                                              \
            return (uint64_t)_Interlocked##op##64((volatile __int64 *)p, (__int64)val);                       \
        }                                                                                                     \
    }

BROV_MSVC_BITOP(and, And)
BROV_MSVC_BITOP(or, Or)
BROV_MSVC_BITOP(xor, Xor)

static __forceinline uint64_t brov_msvc_trunc(uint64_t v, size_t size)
{
    return size == 8 ? v : v & ((UINT64_C(1) << (size * 8)) - 1);
}

#undef atomic_fetch_inc
#undef atomic_fetch_dec
#undef atomic_fetch_add
#undef atomic_fetch_sub
#undef atomic_fetch_and
#undef atomic_fetch_or
#undef atomic_fetch_xor
#undef atomic_inc_fetch
#undef atomic_dec_fetch
#undef atomic_add_fetch
#undef atomic_sub_fetch
#undef atomic_and_fetch
#undef atomic_or_fetch
#undef atomic_xor_fetch
#undef atomic_cmpxchg
#undef atomic_cmpxchg__nocheck
#undef atomic_xchg
#undef atomic_inc
#undef atomic_dec
#undef atomic_add
#undef atomic_sub
#undef atomic_and
#undef atomic_or
#undef atomic_xor

#define atomic_cmpxchg(ptr, old, new) \
    brov_msvc_cmpxchg((ptr), BROV_MSVC_ARG(old), BROV_MSVC_ARG(new), BROV_MSVC_SIZE(ptr))
#define atomic_cmpxchg__nocheck(ptr, old, new) atomic_cmpxchg(ptr, old, new)
#define atomic_xchg(ptr, i) brov_msvc_xchg((ptr), BROV_MSVC_ARG(i), BROV_MSVC_SIZE(ptr))

#define atomic_fetch_add(ptr, n) brov_msvc_fetch_add((ptr), BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_fetch_sub(ptr, n) brov_msvc_fetch_add((ptr), (uint64_t)0 - BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_fetch_inc(ptr) atomic_fetch_add(ptr, 1)
#define atomic_fetch_dec(ptr) atomic_fetch_sub(ptr, 1)
#define atomic_fetch_and(ptr, n) brov_msvc_fetch_and((ptr), BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_fetch_or(ptr, n) brov_msvc_fetch_or((ptr), BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_fetch_xor(ptr, n) brov_msvc_fetch_xor((ptr), BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))

#define atomic_add_fetch(ptr, n) brov_msvc_trunc(atomic_fetch_add(ptr, n) + BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_sub_fetch(ptr, n) brov_msvc_trunc(atomic_fetch_sub(ptr, n) - BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_inc_fetch(ptr) atomic_add_fetch(ptr, 1)
#define atomic_dec_fetch(ptr) atomic_sub_fetch(ptr, 1)
#define atomic_and_fetch(ptr, n) (atomic_fetch_and(ptr, n) & BROV_MSVC_ARG(n))
#define atomic_or_fetch(ptr, n) brov_msvc_trunc(atomic_fetch_or(ptr, n) | BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))
#define atomic_xor_fetch(ptr, n) brov_msvc_trunc(atomic_fetch_xor(ptr, n) ^ BROV_MSVC_ARG(n), BROV_MSVC_SIZE(ptr))

#define atomic_inc(ptr) ((void)atomic_fetch_add(ptr, 1))
#define atomic_dec(ptr) ((void)atomic_fetch_sub(ptr, 1))
#define atomic_add(ptr, n) ((void)atomic_fetch_add(ptr, n))
#define atomic_sub(ptr, n) ((void)atomic_fetch_sub(ptr, n))
#define atomic_and(ptr, n) ((void)atomic_fetch_and(ptr, n))
#define atomic_or(ptr, n) ((void)atomic_fetch_or(ptr, n))
#define atomic_xor(ptr, n) ((void)atomic_fetch_xor(ptr, n))

/* The body of atomic16_cmpxchg on MSVC, which has no 128-bit integer type. */
static __forceinline void brov_msvc_cmpxchg16(volatile void *p, uint64_t cmp_lo, uint64_t cmp_hi, uint64_t new_lo,
                                              uint64_t new_hi, uint64_t *old_lo, uint64_t *old_hi)
{
    __int64 result[2];

    result[0] = (__int64)cmp_lo;
    result[1] = (__int64)cmp_hi;
    _InterlockedCompareExchange128((volatile __int64 *)p, (__int64)new_hi, (__int64)new_lo, result);
    *old_lo = (uint64_t)result[0];
    *old_hi = (uint64_t)result[1];
}

#endif /* _MSC_VER */

#endif
