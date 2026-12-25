// tests/sign_shared_info_test.cpp
//
// signSharedInfo() returns R || S, each a fixed 32 bytes. About 1 signature in
// 128 has an R or an S that starts with a zero byte, which must not be dropped.
#include <catch2/catch_test_macros.hpp>

#include "CommonCryptoUtils.h"

#include <array>
#include <cstdint>
#include <mbedtls/ecdsa.h>
#include <mbedtls/sha256.h>
#include <vector>

namespace {

bool verify(const std::vector<uint8_t>& publicKey, const std::array<uint8_t, 4>& message,
            const std::vector<uint8_t>& signature)
{
    CommonCryptoUtils::EcpGroupGuard grp;
    CommonCryptoUtils::EcpPointGuard q;
    CommonCryptoUtils::MpiGuard r, s;
    uint8_t hash[32];
    mbedtls_sha256(message.data(), message.size(), hash, 0);
    return mbedtls_ecp_group_load(grp, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
           mbedtls_ecp_point_read_binary(grp, q, publicKey.data(), publicKey.size()) == 0 &&
           mbedtls_mpi_read_binary(r, signature.data(), 32) == 0 &&
           mbedtls_mpi_read_binary(s, signature.data() + 32, 32) == 0 &&
           mbedtls_ecdsa_verify(grp, hash, sizeof(hash), q, r, s) == 0;
}

} // namespace

TEST_CASE("signSharedInfo keeps leading zero bytes of R and S")
{
    const std::vector<uint8_t> privateKey(32, 0x11);
    const std::vector<uint8_t> publicKey = CommonCryptoUtils::derive_public_key(privateKey);
    REQUIRE(publicKey.size() == 65);

    // Signing is deterministic, so these messages always give the same signatures.
    int zeroR = 0, zeroS = 0;
    for (uint32_t i = 0; i < 2000; ++i) {
        const std::array<uint8_t, 4> message = {uint8_t(i >> 24), uint8_t(i >> 16),
                                                uint8_t(i >> 8), uint8_t(i)};
        const auto signature = CommonCryptoUtils::signSharedInfo(
            message.data(), message.size(), privateKey.data(), privateKey.size());
        INFO("message " << i);
        REQUIRE(signature.size() == 64);
        REQUIRE(verify(publicKey, message, signature));
        zeroR += signature[0] == 0;
        zeroS += signature[32] == 0;
    }
    // Both cases must really have been covered.
    CHECK(zeroR > 0);
    CHECK(zeroS > 0);
}
