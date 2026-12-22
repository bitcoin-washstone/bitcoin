// Washstone additions are released into the public domain under the Unlicense.
// You may use them however you want. See the UNLICENSE file in this directory.
// (Upstream Bitcoin Core code remains under the MIT license; see COPYING.)

// UNAUDITED, AI-GENERATED CRYPTOGRAPHY. See weakcurve.h. Needs independent review.

#include <washstone/weakcurve.h>

#include <crypto/sha256.h>

#include <array>
#include <cstring>
#include <string_view>

namespace washstone {
namespace {

using u64 = uint64_t;
using u128 = unsigned __int128;

constexpr int LIMBS = 3; // every modulus used here is < 2^192

//! 192-bit unsigned integer, little-endian 64-bit limbs.
struct U192 {
    u64 w[LIMBS]{0, 0, 0};
};

bool IsZero(const U192& a) { return (a.w[0] | a.w[1] | a.w[2]) == 0; }

int Cmp(const U192& a, const U192& b)
{
    for (int i = LIMBS - 1; i >= 0; --i) {
        if (a.w[i] != b.w[i]) return a.w[i] < b.w[i] ? -1 : 1;
    }
    return 0;
}

bool Equal(const U192& a, const U192& b) { return Cmp(a, b) == 0; }

//! r = a + b, returns carry out.
u64 AddRaw(U192& r, const U192& a, const U192& b)
{
    u64 carry = 0;
    for (int i = 0; i < LIMBS; ++i) {
        u128 cur = (u128)a.w[i] + b.w[i] + carry;
        r.w[i] = (u64)cur;
        carry = (u64)(cur >> 64);
    }
    return carry;
}

//! r = a - b, returns borrow out.
u64 SubRaw(U192& r, const U192& a, const U192& b)
{
    u64 borrow = 0;
    for (int i = 0; i < LIMBS; ++i) {
        u128 cur = (u128)a.w[i] - b.w[i] - borrow;
        r.w[i] = (u64)cur;
        borrow = (u64)((cur >> 64) & 1);
    }
    return borrow;
}

bool Bit(const U192& a, int i) { return (a.w[i / 64] >> (i % 64)) & 1; }

int BitLength(const U192& a)
{
    for (int i = LIMBS - 1; i >= 0; --i) {
        if (a.w[i]) {
            int n = 0;
            for (u64 x = a.w[i]; x; x >>= 1) ++n;
            return i * 64 + n;
        }
    }
    return 0;
}

//! Big-endian bytes (at most 24) to integer.
U192 FromBytes(std::span<const unsigned char> be)
{
    U192 r;
    for (size_t i = 0; i < be.size() && i < 24; ++i) {
        size_t pos = be.size() - 1 - i; // byte significance i
        r.w[i / 8] |= (u64)be[pos] << (8 * (i % 8));
    }
    return r;
}

int HexVal(char c) { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; }

U192 FromHex(std::string_view hex)
{
    U192 r;
    for (size_t i = 0; i < hex.size(); ++i) {
        size_t nib = hex.size() - 1 - i;
        r.w[nib / 16] |= (u64)HexVal(hex[i]) << (4 * (nib % 16));
    }
    return r;
}

//! Modulus context for Montgomery arithmetic with R = 2^192. The modulus must be odd and < 2^192.
struct Mod {
    U192 m;
    u64 n0inv{0};   // -m^{-1} mod 2^64
    U192 r_mod_m;   // 2^192 mod m
    U192 r2;        // 2^384 mod m
};

U192 DoubleMod(const U192& x, const U192& m)
{
    U192 r;
    u64 carry = AddRaw(r, x, x);
    if (carry || Cmp(r, m) >= 0) SubRaw(r, r, m);
    return r;
}

Mod MakeMod(std::string_view hex)
{
    Mod c;
    c.m = FromHex(hex);
    u64 x = c.m.w[0]; // Newton iteration for the inverse of m0 modulo 2^64
    for (int i = 0; i < 6; ++i) x *= 2 - c.m.w[0] * x;
    c.n0inv = (u64)0 - x;
    U192 v;
    v.w[0] = 1;
    for (int i = 0; i < 192; ++i) v = DoubleMod(v, c.m);
    c.r_mod_m = v;
    for (int i = 0; i < 192; ++i) v = DoubleMod(v, c.m);
    c.r2 = v;
    return c;
}

//! Montgomery product a*b*R^-1 mod m. Requires a*b < m*R (e.g. a < R and b < m).
U192 MontMul(const Mod& c, const U192& a, const U192& b)
{
    u64 t[LIMBS + 2] = {0, 0, 0, 0, 0};
    for (int i = 0; i < LIMBS; ++i) {
        u128 carry = 0;
        for (int j = 0; j < LIMBS; ++j) {
            u128 cur = (u128)a.w[j] * b.w[i] + t[j] + carry;
            t[j] = (u64)cur;
            carry = cur >> 64;
        }
        u128 cur = (u128)t[LIMBS] + carry;
        t[LIMBS] = (u64)cur;
        t[LIMBS + 1] = (u64)(cur >> 64);

        u64 mfac = t[0] * c.n0inv;
        cur = (u128)mfac * c.m.w[0] + t[0];
        carry = cur >> 64;
        for (int j = 1; j < LIMBS; ++j) {
            cur = (u128)mfac * c.m.w[j] + t[j] + carry;
            t[j - 1] = (u64)cur;
            carry = cur >> 64;
        }
        cur = (u128)t[LIMBS] + carry;
        t[LIMBS - 1] = (u64)cur;
        t[LIMBS] = t[LIMBS + 1] + (u64)(cur >> 64);
        t[LIMBS + 1] = 0;
    }
    U192 r;
    for (int i = 0; i < LIMBS; ++i) r.w[i] = t[i];
    if (t[LIMBS] || Cmp(r, c.m) >= 0) SubRaw(r, r, c.m);
    return r;
}

U192 AddMod(const Mod& c, const U192& a, const U192& b)
{
    U192 r;
    u64 carry = AddRaw(r, a, b);
    if (carry || Cmp(r, c.m) >= 0) SubRaw(r, r, c.m);
    return r;
}

U192 SubMod(const Mod& c, const U192& a, const U192& b)
{
    U192 r;
    if (SubRaw(r, a, b)) AddRaw(r, r, c.m);
    return r;
}

U192 NegMod(const Mod& c, const U192& a) { return IsZero(a) ? a : SubMod(c, c.m, a); }

U192 ToMont(const Mod& c, const U192& a) { return MontMul(c, a, c.r2); }

U192 FromMont(const Mod& c, const U192& a)
{
    U192 one;
    one.w[0] = 1;
    return MontMul(c, a, one);
}

//! x mod m for any x < 2^192.
U192 Reduce(const Mod& c, const U192& x) { return FromMont(c, ToMont(c, x)); }

//! Plain (non-Montgomery) a*b mod m, for a < 2^192 and b < m.
U192 MulModPlain(const Mod& c, const U192& a, const U192& b) { return MontMul(c, MontMul(c, a, c.r2), b); }

//! a^e mod m, with a and the result in Montgomery form, e a plain integer.
U192 PowMont(const Mod& c, const U192& a, const U192& e)
{
    U192 result = c.r_mod_m; // 1 in Montgomery form
    for (int i = BitLength(e) - 1; i >= 0; --i) {
        result = MontMul(c, result, result);
        if (Bit(e, i)) result = MontMul(c, result, a);
    }
    return result;
}

// ---------------------------------------------------------------------------
// Curve y^2 = x^3 + b over F_p (a = 0 for both secp160k1 and secp192k1).
// ---------------------------------------------------------------------------

struct Jac {
    U192 X, Y, Z; // Montgomery form; Z == 0 means the point at infinity
};

struct Curve {
    Mod p, n;
    U192 b_m, gx_m, gy_m; // Montgomery form in F_p
    U192 sqrt_exp;        // (p + 1) / 4
    size_t L, M;          // field / scalar byte lengths
    std::array<unsigned char, 32> tag; // SHA256("WASHSTONE/<name>/challenge")
};

Curve MakeCurve(std::string_view name, std::string_view p, std::string_view n, std::string_view b,
                std::string_view gx, std::string_view gy, size_t L, size_t M)
{
    Curve c;
    c.p = MakeMod(p);
    c.n = MakeMod(n);
    c.b_m = ToMont(c.p, FromHex(b));
    c.gx_m = ToMont(c.p, FromHex(gx));
    c.gy_m = ToMont(c.p, FromHex(gy));
    U192 pp1 = c.p.m, one;
    one.w[0] = 1;
    AddRaw(pp1, pp1, one);
    for (int i = 0; i < LIMBS; ++i) { // shift right by 2
        pp1.w[i] = (pp1.w[i] >> 2) | (i + 1 < LIMBS ? pp1.w[i + 1] << 62 : 0);
    }
    c.sqrt_exp = pp1;
    c.L = L;
    c.M = M;
    std::string t = "WASHSTONE/" + std::string(name) + "/challenge";
    CSHA256().Write(reinterpret_cast<const unsigned char*>(t.data()), t.size()).Finalize(c.tag.data());
    return c;
}

const Curve& GetCurve(CurveId id)
{
    static const Curve k160 = MakeCurve("secp160k1",
        "fffffffffffffffffffffffffffffffeffffac73",
        "0100000000000000000001b8fa16dfab9aca16b6b3",
        "7",
        "3b4c382ce37aa192a4019e763036f4f5dd4d7ebb",
        "938cf935318fdced6bc28286531733c3f03c4fee", 20, 21);
    static const Curve k192 = MakeCurve("secp192k1",
        "fffffffffffffffffffffffffffffffffffffffeffffee37",
        "fffffffffffffffffffffffe26f2fc170f69466a74defd8d",
        "3",
        "db4ff10ec057e9ae26b07d0280b7f4341da5d1b1eae06c7d",
        "9b2f2f6d9c5628a7844163d015be86344082aa88d95e2f9d", 24, 24);
    return id == CurveId::SECP160K1 ? k160 : k192;
}

U192 FMul(const Curve& c, const U192& a, const U192& b) { return MontMul(c.p, a, b); }
U192 FAdd(const Curve& c, const U192& a, const U192& b) { return AddMod(c.p, a, b); }
U192 FSub(const Curve& c, const U192& a, const U192& b) { return SubMod(c.p, a, b); }

Jac Infinity()
{
    Jac j;
    return j; // all zero => Z == 0
}

//! Doubling for a = 0 (EFD dbl-2009-l).
Jac Dbl(const Curve& c, const Jac& P)
{
    if (IsZero(P.Z)) return Infinity();
    U192 A = FMul(c, P.X, P.X);
    U192 B = FMul(c, P.Y, P.Y);
    U192 C = FMul(c, B, B);
    U192 XB = FAdd(c, P.X, B);
    U192 D = FSub(c, FSub(c, FMul(c, XB, XB), A), C);
    D = FAdd(c, D, D);
    U192 E = FAdd(c, FAdd(c, A, A), A);
    U192 F = FMul(c, E, E);
    Jac R;
    R.X = FSub(c, F, FAdd(c, D, D));
    U192 C8 = FAdd(c, C, C);
    C8 = FAdd(c, C8, C8);
    C8 = FAdd(c, C8, C8);
    R.Y = FSub(c, FMul(c, E, FSub(c, D, R.X)), C8);
    U192 YZ = FMul(c, P.Y, P.Z);
    R.Z = FAdd(c, YZ, YZ);
    return R;
}

//! General Jacobian addition (EFD add-2007-bl style), handling every special case.
Jac Add(const Curve& c, const Jac& P, const Jac& Q)
{
    if (IsZero(P.Z)) return Q;
    if (IsZero(Q.Z)) return P;
    U192 Z1Z1 = FMul(c, P.Z, P.Z);
    U192 Z2Z2 = FMul(c, Q.Z, Q.Z);
    U192 U1 = FMul(c, P.X, Z2Z2);
    U192 U2 = FMul(c, Q.X, Z1Z1);
    U192 S1 = FMul(c, FMul(c, P.Y, Q.Z), Z2Z2);
    U192 S2 = FMul(c, FMul(c, Q.Y, P.Z), Z1Z1);
    if (Equal(U1, U2)) {
        if (Equal(S1, S2)) return Dbl(c, P);
        return Infinity(); // P == -Q
    }
    U192 H = FSub(c, U2, U1);
    U192 Rr = FSub(c, S2, S1);
    U192 HH = FMul(c, H, H);
    U192 HHH = FMul(c, H, HH);
    U192 V = FMul(c, U1, HH);
    Jac R;
    R.X = FSub(c, FSub(c, FMul(c, Rr, Rr), HHH), FAdd(c, V, V));
    R.Y = FSub(c, FMul(c, Rr, FSub(c, V, R.X)), FMul(c, S1, HHH));
    R.Z = FMul(c, FMul(c, P.Z, Q.Z), H);
    return R;
}

//! s*G + t*P by simultaneous double-and-add (Strauss-Shamir). Scalars are plain integers < n.
Jac DoubleScalarMul(const Curve& c, const U192& s, const Jac& P, const U192& t)
{
    Jac G;
    G.X = c.gx_m;
    G.Y = c.gy_m;
    G.Z = c.p.r_mod_m; // 1 in Montgomery form
    Jac table[4] = {Infinity(), G, P, Add(c, G, P)};
    int bits = std::max(BitLength(s), BitLength(t));
    Jac R = Infinity();
    for (int i = bits - 1; i >= 0; --i) {
        R = Dbl(c, R);
        int sel = (Bit(s, i) ? 1 : 0) | (Bit(t, i) ? 2 : 0);
        if (sel) R = Add(c, R, table[sel]);
    }
    return R;
}

//! Decode a compressed point; false if x >= p or x is not on the curve.
bool ParsePubkey(const Curve& c, std::span<const unsigned char> pub, Jac& out)
{
    if (pub.size() != c.L + 1 || (pub[0] != 0x02 && pub[0] != 0x03)) return false;
    U192 x = FromBytes(pub.subspan(1));
    if (Cmp(x, c.p.m) >= 0) return false;
    U192 xm = ToMont(c.p, x);
    U192 y2 = FAdd(c, FMul(c, FMul(c, xm, xm), xm), c.b_m);
    U192 ym = PowMont(c.p, y2, c.sqrt_exp); // valid since p = 3 mod 4 for both curves
    if (!Equal(FMul(c, ym, ym), y2)) return false;
    bool odd = FromMont(c.p, ym).w[0] & 1;
    if (odd != (pub[0] == 0x03)) ym = NegMod(c.p, ym);
    out.X = xm;
    out.Y = ym;
    out.Z = c.p.r_mod_m;
    return true;
}

//! e = SHA256(tag || tag || R.x || pubkey || msg) interpreted big-endian, reduced mod n.
U192 Challenge(const Curve& c, std::span<const unsigned char> rx, std::span<const unsigned char> pub,
               std::span<const unsigned char> msg32)
{
    unsigned char h[32];
    CSHA256 hasher;
    hasher.Write(c.tag.data(), 32).Write(c.tag.data(), 32);
    hasher.Write(rx.data(), rx.size()).Write(pub.data(), pub.size()).Write(msg32.data(), msg32.size());
    hasher.Finalize(h);
    U192 hi = FromBytes(std::span<const unsigned char>(h, 8));      // top 64 bits
    U192 lo = FromBytes(std::span<const unsigned char>(h + 8, 24)); // low 192 bits
    // h = hi * 2^192 + lo
    return AddMod(c.n, MulModPlain(c.n, hi, c.n.r_mod_m), Reduce(c.n, lo));
}

} // namespace

namespace {
// 02 || x. See the warning in weakcurve.h: declared, not derived.
constexpr unsigned char BOUNTY_SECP160K1[PUBKEY_SIZE_SECP160K1]{
    0x02, 0x13, 0x37, 0xc0, 0xde, 0xc0, 0xff, 0xee, 0x00, 0xba, 0x5e,
    0xba, 0x11, 0xde, 0xad, 0xc0, 0xde, 0x0f, 0xf1, 0xce, 0x01};
constexpr unsigned char BOUNTY_SECP192K1[PUBKEY_SIZE_SECP192K1]{
    0x02, 0x13, 0x37, 0xc0, 0xde, 0xc0, 0xff, 0xee, 0x00, 0xba, 0x5e, 0xba, 0x11,
    0xde, 0xad, 0xc0, 0xde, 0x0f, 0xf1, 0xce, 0x00, 0x5e, 0xed, 0x1e, 0x55};
} // namespace

std::span<const unsigned char> BountyPubkey(CurveId curve)
{
    return curve == CurveId::SECP160K1 ? std::span<const unsigned char>{BOUNTY_SECP160K1}
                                       : std::span<const unsigned char>{BOUNTY_SECP192K1};
}

bool IsValidPubkey(std::span<const unsigned char> pubkey)
{
    const auto id = CurveForPubkeySize(pubkey.size());
    Jac P;
    return id && ParsePubkey(GetCurve(*id), pubkey, P);
}

std::optional<CurveId> CurveForPubkeySize(size_t size)
{
    if (size == PUBKEY_SIZE_SECP160K1) return CurveId::SECP160K1;
    if (size == PUBKEY_SIZE_SECP192K1) return CurveId::SECP192K1;
    return std::nullopt;
}

size_t SignatureSize(CurveId curve)
{
    return curve == CurveId::SECP160K1 ? SIG_SIZE_SECP160K1 : SIG_SIZE_SECP192K1;
}

bool VerifySchnorr(std::span<const unsigned char> pubkey, std::span<const unsigned char> sig,
                   std::span<const unsigned char> msg32)
{
    const auto id = CurveForPubkeySize(pubkey.size());
    if (!id || msg32.size() != 32 || sig.size() != SignatureSize(*id)) return false;
    const Curve& c = GetCurve(*id);

    U192 rx = FromBytes(sig.first(c.L));
    U192 s = FromBytes(sig.subspan(c.L));
    if (Cmp(rx, c.p.m) >= 0 || Cmp(s, c.n.m) >= 0) return false;

    Jac P;
    if (!ParsePubkey(c, pubkey, P)) return false;

    U192 e = Challenge(c, sig.first(c.L), pubkey, msg32);
    U192 eneg = NegMod(c.n, e); // n - e (or 0)

    Jac R = DoubleScalarMul(c, s, P, eneg); // s*G - e*P
    if (IsZero(R.Z)) return false;

    U192 zinv = PowMont(c.p, R.Z, [&] { // Fermat inverse: z^(p-2)
        U192 e2 = c.p.m, two;
        two.w[0] = 2;
        SubRaw(e2, e2, two);
        return e2;
    }());
    U192 zinv2 = FMul(c, zinv, zinv);
    U192 x = FromMont(c.p, FMul(c, R.X, zinv2));
    U192 y = FromMont(c.p, FMul(c, FMul(c, R.Y, zinv2), zinv));
    return !(y.w[0] & 1) && Equal(x, rx);
}

} // namespace washstone
