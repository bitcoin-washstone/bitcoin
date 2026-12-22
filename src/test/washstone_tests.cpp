// Washstone additions are released into the public domain under the Unlicense.
// You may use them however you want. See src/washstone/UNLICENSE.
// (Upstream Bitcoin Core code remains under the MIT license; see COPYING.)

// UNAUDITED, AI-GENERATED CRYPTOGRAPHY TESTS. See src/washstone/weakcurve.h.

#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <test/util/setup_common.h>
#include <test/washstone_vectors.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <washstone/weakcurve.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(washstone_tests, BasicTestingSetup)

namespace {
struct Vector {
    std::string curve, note;
    std::vector<unsigned char> pub, sig, msg;
    bool expected;
};

std::vector<Vector> LoadVectors()
{
    std::vector<Vector> out;
    for (const auto& line : util::Split<std::string_view>(WASHSTONE_VECTORS, '\n')) {
        if (line.empty()) continue;
        const auto f = util::Split<std::string_view>(line, ' ');
        BOOST_REQUIRE_EQUAL(f.size(), 6U);
        out.push_back({std::string{f[0]}, std::string{f[5]}, ParseHex(f[1]), ParseHex(f[2]), ParseHex(f[3]), f[4] == "1"});
    }
    return out;
}

//! Checker that verifies weak signatures against a fixed message (no sighash), for interpreter-level tests.
class FixedMsgChecker : public BaseSignatureChecker
{
    std::vector<unsigned char> m_msg;

public:
    explicit FixedMsgChecker(std::vector<unsigned char> msg) : m_msg(std::move(msg)) {}
    bool CheckWeakSchnorrSignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion, ScriptExecutionData&, ScriptError* serror) const override
    {
        if (!washstone::VerifySchnorr(pubkey, sig, m_msg)) {
            if (serror) *serror = SCRIPT_ERR_SCHNORR_SIG;
            return false;
        }
        return true;
    }
};

//! Evaluate `<sig> <pubkey> OP_CHECKSIG` as tapscript.
bool EvalCheckSig(const std::vector<unsigned char>& sig, const std::vector<unsigned char>& pub, const BaseSignatureChecker& checker,
                  script_verify_flags flags, int64_t weight, ScriptError& err, std::vector<std::vector<unsigned char>>& stack)
{
    stack = {sig};
    CScript script;
    script << pub << OP_CHECKSIG;
    ScriptExecutionData execdata;
    execdata.m_validation_weight_left_init = true;
    execdata.m_validation_weight_left = weight;
    return EvalScript(stack, script, flags, checker, SigVersion::TAPSCRIPT, execdata, &err);
}
} // namespace

BOOST_AUTO_TEST_CASE(sizes_select_curve)
{
    BOOST_CHECK(washstone::CurveForPubkeySize(21) == washstone::CurveId::SECP160K1);
    BOOST_CHECK(washstone::CurveForPubkeySize(25) == washstone::CurveId::SECP192K1);
    for (size_t n : {0, 1, 20, 22, 24, 26, 32, 33, 65, 66}) BOOST_CHECK(!washstone::CurveForPubkeySize(n));
    BOOST_CHECK_EQUAL(washstone::SignatureSize(washstone::CurveId::SECP160K1), 41U);
    BOOST_CHECK_EQUAL(washstone::SignatureSize(washstone::CurveId::SECP192K1), 48U);
}

BOOST_AUTO_TEST_CASE(bounty_keys)
{
    for (auto id : {washstone::CurveId::SECP160K1, washstone::CurveId::SECP192K1}) {
        const auto key = washstone::BountyPubkey(id);
        BOOST_CHECK(washstone::CurveForPubkeySize(key.size()) == id);
        BOOST_CHECK_EQUAL(key[0], 0x02);
        BOOST_CHECK(washstone::IsValidPubkey(key));
        // A flipped parity prefix is still a valid point; a wrong size or prefix is not.
        std::vector<unsigned char> odd(key.begin(), key.end());
        odd[0] = 0x03;
        BOOST_CHECK(washstone::IsValidPubkey(odd));
        odd[0] = 0x04;
        BOOST_CHECK(!washstone::IsValidPubkey(odd));
        BOOST_CHECK(!washstone::IsValidPubkey(key.first(key.size() - 1)));
        // The bounty is unspent in the sense that a garbage signature does not verify.
        const std::vector<unsigned char> junk(washstone::SignatureSize(id), 0xAB), msg(32, 1);
        BOOST_CHECK(!washstone::VerifySchnorr(key, junk, msg));
    }
    BOOST_CHECK(washstone::BountyPubkey(washstone::CurveId::SECP160K1)[1] == 0x13);
}

BOOST_AUTO_TEST_CASE(reference_vectors)
{
    const auto vectors = LoadVectors();
    BOOST_CHECK_GT(vectors.size(), 100U);
    size_t valid{0};
    for (const auto& v : vectors) {
        BOOST_CHECK_MESSAGE(washstone::VerifySchnorr(v.pub, v.sig, v.msg) == v.expected, v.curve + " " + v.note);
        valid += v.expected;
    }
    BOOST_CHECK_GT(valid, 40U);
}

BOOST_AUTO_TEST_CASE(interpreter_gating)
{
    const auto vectors = LoadVectors();
    for (const auto& want : {std::string{"secp160k1"}, std::string{"secp192k1"}}) {
        const Vector* good{nullptr};
        for (const auto& v : vectors) {
            if (v.curve == want && v.expected && v.note == "valid_0") good = &v;
        }
        BOOST_REQUIRE(good);
        FixedMsgChecker checker{good->msg};
        ScriptError err;
        std::vector<std::vector<unsigned char>> stack;
        const int64_t plenty{100000};

        // Without the flag, any non-empty signature "succeeds": the key size is an unknown type.
        std::vector<unsigned char> junk(good->sig.size(), 0xAB);
        BOOST_CHECK(EvalCheckSig(junk, good->pub, checker, SCRIPT_VERIFY_NONE, plenty, err, stack));
        BOOST_CHECK(stack.back() == std::vector<unsigned char>{1});

        // With the flag, a valid signature succeeds.
        BOOST_CHECK(EvalCheckSig(good->sig, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, plenty, err, stack));
        BOOST_CHECK(stack.back() == std::vector<unsigned char>{1});

        // With the flag, a bad non-empty signature fails the whole script.
        auto bad = good->sig;
        bad[3] ^= 1;
        BOOST_CHECK(!EvalCheckSig(bad, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, plenty, err, stack));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_SCHNORR_SIG);

        // An empty signature is not an error: it pushes false.
        BOOST_CHECK(EvalCheckSig({}, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, plenty, err, stack));
        BOOST_CHECK(stack.back().empty());

        // Weak signatures are charged more validation weight than a normal sigop (50): 5x = 250.
        BOOST_CHECK(!EvalCheckSig(good->sig, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, 100, err, stack));
        BOOST_CHECK_EQUAL(err, SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT);
        BOOST_CHECK(EvalCheckSig(good->sig, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, 250, err, stack));
        BOOST_CHECK(!EvalCheckSig(good->sig, good->pub, checker, SCRIPT_VERIFY_WASHSTONE, 249, err, stack));
    }
}

BOOST_AUTO_TEST_SUITE_END()
