// Washstone additions are released into the public domain under the Unlicense.
// You may use them however you want. See the UNLICENSE file in this directory.
// (Upstream Bitcoin Core code remains under the MIT license; see COPYING.)

#ifndef BITCOIN_WASHSTONE_WEAKCURVE_H
#define BITCOIN_WASHSTONE_WEAKCURVE_H

// ===========================================================================
//  WARNING: UNAUDITED, AI-GENERATED CRYPTOGRAPHY.
//
//  This code was written by an AI model (Claude) and has NOT been reviewed by
//  a cryptographer. It implements signature verification on two DELIBERATELY
//  WEAK curves (secp160k1, secp192k1) for use as "canary" outputs.
//
//  - Do not use it to protect funds you cannot afford to lose.
//  - Do not assume it is correct, constant-time, or free of consensus bugs.
//  - It needs independent scrutiny before any use beyond experimentation.
//
//  Verification handles only public data, so it is NOT constant time.
// ===========================================================================

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace washstone {

enum class CurveId { SECP160K1, SECP192K1 };

//! Compressed SEC1 public key sizes (1 prefix byte + field element).
inline constexpr size_t PUBKEY_SIZE_SECP160K1{21};
inline constexpr size_t PUBKEY_SIZE_SECP192K1{25};
//! Signature sizes: R.x (field element) || s (scalar).
inline constexpr size_t SIG_SIZE_SECP160K1{41};
inline constexpr size_t SIG_SIZE_SECP192K1{48};

//! Which curve a public key of this size selects, if any.
std::optional<CurveId> CurveForPubkeySize(size_t size);

//! Expected signature size for a curve.
size_t SignatureSize(CurveId curve);

//! True iff `pubkey` is a well-formed compressed point on the curve its size selects.
bool IsValidPubkey(std::span<const unsigned char> pubkey);

//! The canonical public-bounty public key for a curve (compressed SEC1).
//!
//! DECLARED, NOT DERIVED: these keys were picked by hand as leetspeak-flavoured x-coordinates that
//! happen to lie on the curve. They were never generated from a private key, and the authors do not
//! know one, but that cannot be proven. A hash-derived or "rigid" key could be proven. Solving the
//! discrete logarithm of the key lets you spend the bounty output (see doc/washstone.md).
std::span<const unsigned char> BountyPubkey(CurveId curve);

//! Verify a BIP-340-shaped Schnorr signature (see doc/washstone.md).
//! @param[in] pubkey  Compressed SEC1 public key; its size selects the curve.
//! @param[in] sig     R.x || s
//! @param[in] msg32   32-byte message (the tapscript signature hash).
//! Returns false for any malformed input; never throws.
bool VerifySchnorr(std::span<const unsigned char> pubkey,
                   std::span<const unsigned char> sig,
                   std::span<const unsigned char> msg32);

} // namespace washstone

#endif // BITCOIN_WASHSTONE_WEAKCURVE_H
