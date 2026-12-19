package Basalt.Sip.Network

/// Constant-time multi-precision unsigned Montgomery arithmetic supporting NIST P-256 (8 words), NIST P-384 (12 words), and RSA-2048/4096 (64..128 words).
public shared class WebPkiBigInt {
    /// Maximum supported limb count (128 x 32-bit words = 4,096 bits).
    public const MaxWords int32 = 128

    /// Reusable CIOS Montgomery product accumulator (up to 130 words).
    private var _t[]uint32 = [130]uint32{}

    /// Reusable conditional-subtraction scratch buffer (up to 128 words).
    private var _sub[]uint32 = [128]uint32{}

    /// Reusable Montgomery exponentiation base buffer (up to 128 words).
    private var _powBase[]uint32 = [128]uint32{}

    /// Reusable Montgomery exponentiation accumulator buffer (up to 128 words).
    private var _powAcc[]uint32 = [128]uint32{}

    /// Reusable Montgomery constant-1 operand buffer (up to 128 words).
    private var _one[]uint32 = [128]uint32{}

    /// Sets <paramref name="dst"/>[0..k-1] to zero.
    /// @param dst Destination word array.
    /// @param k Active limb count.
    public func Zero(dst[]uint32, k int32) void {
        var i int32 = 0
        while i < k {
            dst[i] = 0U
            i = i + 1
        }
    }

    /// Copies <paramref name="k"/> words from <paramref name="src"/> into <paramref name="dst"/>.
    /// @param dst Destination word array.
    /// @param src Source word array.
    /// @param k Active limb count.
    public func Copy(dst[]uint32, src[]uint32, k int32) void {
        var i int32 = 0
        while i < k {
            dst[i] = src[i]
            i = i + 1
        }
    }

    /// Returns true when all <paramref name="k"/> words of <paramref name="a"/> are zero.
    /// @param a Source word array.
    /// @param k Active limb count.
    /// @returns True when <paramref name="a"/> equals 0.
    public func IsZero(a[]uint32, k int32) bool {
        var acc uint32 = 0U
        var i int32 = 0
        while i < k {
            acc = acc | a[i]
            i = i + 1
        }
        return acc == 0U
    }

    /// Compares two <paramref name="k"/>-word little-endian integers.
    /// @param a First operand.
    /// @param b Second operand.
    /// @param k Active limb count.
    /// @returns -1 if a < b, 0 if a == b, 1 if a > b.
    public func Compare(a[]uint32, b[]uint32, k int32) int32 {
        var i = k - 1
        while i >= 0 {
            if a[i] < b[i] {
                return -1
            }
            if a[i] > b[i] {
                return 1
            }
            i = i - 1
        }
        return 0
    }

    /// Compares two <paramref name="k"/>-word integers in constant time.
    /// @param a First operand.
    /// @param b Second operand.
    /// @param k Active limb count.
    /// @returns True when all <paramref name="k"/> words match.
    public func Equals(a[]uint32, b[]uint32, k int32) bool {
        var diff uint32 = 0U
        var i int32 = 0
        while i < k {
            diff = diff | (a[i] ^ b[i])
            i = i + 1
        }
        return diff == 0U
    }

    /// Loads a big-endian byte slice of length <paramref name="byteLen"/> into <paramref name="k"/> little-endian 32-bit words.
    /// @param src Source big-endian byte array.
    /// @param off Starting offset in <paramref name="src"/>.
    /// @param byteLen Exact byte length (must be <= 4 * k).
    /// @param dst Destination little-endian word array.
    /// @param k Active limb count.
    public func FromBeBytes(src[]uint8, off int32, byteLen int32, dst[]uint32, k int32) void {
        Zero(dst, k)
        var i int32 = 0
        while i < byteLen {
            let b = uint32(src[off + byteLen - 1 - i])
            let wIdx = i >> 2
            let shift = (i & 3) << 3
            if wIdx < k {
                dst[wIdx] = dst[wIdx] | (b << shift)
            }
            i = i + 1
        }
    }

    /// Serializes a <paramref name="k"/>-word little-endian integer into <paramref name="byteLen"/> big-endian bytes.
    /// @param src Source little-endian word array.
    /// @param k Active limb count.
    /// @param dst Destination byte array.
    /// @param off Starting offset in <paramref name="dst"/>.
    /// @param byteLen Exact big-endian output byte length.
    public func ToBeBytes(src[]uint32, k int32, dst[]uint8, off int32, byteLen int32) void {
        var i int32 = 0
        while i < byteLen {
            let wIdx = i >> 2
            let shift = (i & 3) << 3
            let b = if wIdx < k {
                uint8((src[wIdx] >> shift) & 0xFFU)
            } else {
                0U
            }
            dst[off + byteLen - 1 - i] = b
            i = i + 1
        }
    }

    /// Computes `(a + b) mod m` in constant time for operands in `[0, m)`.
    /// @param dst Destination word array (may alias operands).
    /// @param a First operand.
    /// @param b Second operand.
    /// @param m Odd modulus.
    /// @param k Active limb count.
    public func ModAdd(dst[]uint32, a[]uint32, b[]uint32, m[]uint32, k int32) void {
        var carry uint64 = 0UL
        var i int32 = 0
        while i < k {
            let sum = uint64(a[i]) + uint64(b[i]) + carry
            _t[i] = uint32(sum & 0xFFFFFFFFUL)
            carry = sum >> 32
            i = i + 1
        }
        var borrow uint64 = 0UL
        i = 0
        while i < k {
            let ai = uint64(_t[i])
            let mi = uint64(m[i]) + borrow
            if ai >= mi {
                _sub[i] = uint32((ai - mi) & 0xFFFFFFFFUL)
                borrow = 0UL
            } else {
                _sub[i] = uint32(((ai + 0x100000000UL) - mi) & 0xFFFFFFFFUL)
                borrow = 1UL
            }
            i = i + 1
        }
        let useSub = carry != 0UL || borrow == 0UL
        let mask uint32 = if useSub {
            0xFFFFFFFFU
        } else {
            0U
        }
        i = 0
        while i < k {
            dst[i] = (_t[i] & (~mask)) | (_sub[i] & mask)
            i = i + 1
        }
    }

    /// Computes `(a - b) mod m` in constant time for operands in `[0, m)`.
    /// @param dst Destination word array (may alias operands).
    /// @param a Minuend.
    /// @param b Subtrahend.
    /// @param m Odd modulus.
    /// @param k Active limb count.
    public func ModSub(dst[]uint32, a[]uint32, b[]uint32, m[]uint32, k int32) void {
        var borrow uint64 = 0UL
        var i int32 = 0
        while i < k {
            let ai = uint64(a[i])
            let bi = uint64(b[i]) + borrow
            if ai >= bi {
                _t[i] = uint32((ai - bi) & 0xFFFFFFFFUL)
                borrow = 0UL
            } else {
                _t[i] = uint32(((ai + 0x100000000UL) - bi) & 0xFFFFFFFFUL)
                borrow = 1UL
            }
            i = i + 1
        }
        var carry uint64 = 0UL
        i = 0
        while i < k {
            let sum = uint64(_t[i]) + uint64(m[i]) + carry
            _sub[i] = uint32(sum & 0xFFFFFFFFUL)
            carry = sum >> 32
            i = i + 1
        }
        let mask uint32 = if borrow != 0UL {
            0xFFFFFFFFU
        } else {
            0U
        }
        i = 0
        while i < k {
            dst[i] = (_t[i] & (~mask)) | (_sub[i] & mask)
            i = i + 1
        }
    }

    /// Computes the Montgomery parameter `-m0^(-1) mod 2^32` for any odd 32-bit low word <paramref name="m0"/>.
    /// @param m0 Least-significant 32-bit word of an odd modulus.
    /// @returns 32-bit Montgomery reduction factor `n0inv`.
    public func ComputeMontN0Inv(m0 uint32) uint32 {
        var inv uint32 = 1U
        var step int32 = 0
        while step < 5 {
            inv = inv * (2U - (m0 * inv))
            step = step + 1
        }
        return 0U - inv
    }

    /// Computes `R^2 mod m = 2^(64 * k) mod m` by modular doubling for any odd <paramref name="k"/>-word modulus <paramref name="m"/>.
    /// @param m Odd modulus.
    /// @param k Active limb count.
    /// @param outR2 Destination word array receiving `R^2 mod m`.
    public func ComputeMontR2(m[]uint32, k int32, outR2[]uint32) void {
        Zero(outR2, k)
        outR2[0] = 1U
        let totalDoubles = 64 * k
        var i int32 = 0
        while i < totalDoubles {
            ModAdd(outR2, outR2, outR2, m, k)
            i = i + 1
        }
    }

    /// Computes constant-time CIOS Montgomery multiplication `(a * b * R^(-1)) mod m` into <paramref name="dst"/>.
    /// @param dst Destination word array (may alias <paramref name="a"/> or <paramref name="b"/>).
    /// @param a First operand in `[0, m)`.
    /// @param b Second operand in `[0, m)`.
    /// @param m Odd modulus.
    /// @param k Active limb count.
    /// @param n0inv Precomputed `-m[0]^(-1) mod 2^32`.
    public func MontMul(dst[]uint32, a[]uint32, b[]uint32, m[]uint32, k int32, n0inv uint32) void {
        var i int32 = 0
        while i <= (k + 1) {
            _t[i] = 0U
            i = i + 1
        }

        i = 0
        while i < k {
            var carry uint64 = 0UL
            let ai = uint64(a[i])
            var j int32 = 0
            while j < k {
                let sum = uint64(_t[j]) + (ai * uint64(b[j])) + carry
                _t[j] = uint32(sum & 0xFFFFFFFFUL)
                carry = sum >> 32
                j = j + 1
            }
            let hi = uint64(_t[k]) + carry
            _t[k] = uint32(hi & 0xFFFFFFFFUL)
            _t[k + 1] = uint32(hi >> 32)

            let u = uint64(uint32(_t[0] * n0inv))
            let red0 = uint64(_t[0]) + (u * uint64(m[0]))
            carry = red0 >> 32
            j = 1
            while j < k {
                let sum = uint64(_t[j]) + (u * uint64(m[j])) + carry
                _t[j - 1] = uint32(sum & 0xFFFFFFFFUL)
                carry = sum >> 32
                j = j + 1
            }
            let sumK = uint64(_t[k]) + carry
            _t[k - 1] = uint32(sumK & 0xFFFFFFFFUL)
            carry = sumK >> 32
            _t[k] = uint32((uint64(_t[k + 1]) + carry) & 0xFFFFFFFFUL)
            _t[k + 1] = 0U
            i = i + 1
        }

        var borrow uint64 = 0UL
        i = 0
        while i < k {
            let ti = uint64(_t[i])
            let mi = uint64(m[i]) + borrow
            if ti >= mi {
                _sub[i] = uint32((ti - mi) & 0xFFFFFFFFUL)
                borrow = 0UL
            } else {
                _sub[i] = uint32(((ti + 0x100000000UL) - mi) & 0xFFFFFFFFUL)
                borrow = 1UL
            }
            i = i + 1
        }

        let useSub = _t[k] != 0U || borrow == 0UL
        let mask uint32 = if useSub {
            0xFFFFFFFFU
        } else {
            0U
        }
        i = 0
        while i < k {
            dst[i] = (_t[i] & (~mask)) | (_sub[i] & mask)
            i = i + 1
        }
    }

    /// Computes `base^exp mod m` for a public 32-bit RSA exponent (e.g. 65537) using Montgomery exponentiation.
    /// @param dst Destination word array receiving `base^exp mod m`.
    /// @param baseVal Input operand in `[0, m)`.
    /// @param exp Public 32-bit exponent (>= 3).
    /// @param m Odd modulus.
    /// @param r2 Precomputed `R^2 mod m`.
    /// @param k Active limb count.
    /// @param n0inv Precomputed `-m[0]^(-1) mod 2^32`.
    public func MontPowSmallExp(
        dst[]uint32,
        baseVal[]uint32,
        exp uint32,
        m[]uint32,
        r2[]uint32,
        k int32,
        n0inv uint32
    ) void {
        Zero(_one, k)
        _one[0] = 1U
        MontMul(_powBase, baseVal, r2, m, k, n0inv)
        MontMul(_powAcc, _one, r2, m, k, n0inv)

        var topBit int32 = 31
        while topBit > 0 && ((exp >> topBit) & 1U) == 0U {
            topBit = topBit - 1
        }
        var bit = topBit
        while bit >= 0 {
            MontMul(_powAcc, _powAcc, _powAcc, m, k, n0inv)
            if ((exp >> bit) & 1U) != 0U {
                MontMul(_powAcc, _powAcc, _powBase, m, k, n0inv)
            }
            bit = bit - 1
        }
        MontMul(dst, _powAcc, _one, m, k, n0inv)
    }

    /// Computes `base^exp mod m` for a multi-word public exponent (such as `p - 2` or `n - 2` Fermat inversion) using Montgomery exponentiation.
    /// @param dst Destination word array receiving `base^exp mod m`.
    /// @param baseVal Input operand in `[0, m)`.
    /// @param exp Multi-word little-endian exponent.
    /// @param m Odd modulus.
    /// @param r2 Precomputed `R^2 mod m`.
    /// @param k Active limb count.
    /// @param n0inv Precomputed `-m[0]^(-1) mod 2^32`.
    public func MontPowBigExp(
        dst[]uint32,
        baseVal[]uint32,
        exp[]uint32,
        m[]uint32,
        r2[]uint32,
        k int32,
        n0inv uint32
    ) void {
        Zero(_one, k)
        _one[0] = 1U
        MontMul(_powBase, baseVal, r2, m, k, n0inv)
        MontMul(_powAcc, _one, r2, m, k, n0inv)

        var bit = (32 * k) - 1
        var started = false
        while bit >= 0 {
            let b = (exp[bit >> 5] >> (bit & 31)) & 1U
            if started {
                MontMul(_powAcc, _powAcc, _powAcc, m, k, n0inv)
                if b != 0U {
                    MontMul(_powAcc, _powAcc, _powBase, m, k, n0inv)
                }
            } else if b != 0U {
                Copy(_powAcc, _powBase, k)
                started = true
            }
            bit = bit - 1
        }
        MontMul(dst, _powAcc, _one, m, k, n0inv)
    }
}
