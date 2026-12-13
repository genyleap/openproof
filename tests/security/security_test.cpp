#include <utility>
#include <iostream>
#include <chrono>
#include <algorithm>
#include <gtest/gtest.h>

#include <cstddef>
#include <memory>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/params.h>

import openproof.foundation;
import openproof.security;

namespace fnd = openproof::foundation;

namespace sec = openproof::security;

namespace {

constexpr std::string_view kTestRsaPublicKey = R"PEM(-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxQQ9mwfAEgVMWUY1rcqU
Q4YMPqUwXvppmoB2ffh5TXTN2YGR14AmL5wcCvxvA/LdmJ55vLWryzt6CBjp+1Ym
1pkT5jKpfKGPF+BC4PmqHo7SSR/Hr/e9lHHVQr1BHvxPHw8tC6jOWueB6HrZLUar
+xg6ix+x/mJmB85zL2C21LgKzLbiIOkPWpOE29CQ4RgnpFLtUegBFJTn+7op70O1
MfwasR7O/YMVe/Hq/LLhoVh64Il+6aLNgSSuU6wEvmAMRPJi6JYH4GhUsKaXvy+W
7D1jmGHYDJZCA2E/GuOinFTHuQIHt/dQtJ73GX2SH+TniwPrYZQmJbPS1QQxdJeb
2wIDAQAB
-----END PUBLIC KEY-----
)PEM";

[[nodiscard]] std::string generatedEcPrivateKey(std::string_view curve)
{
    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (context == nullptr || EVP_PKEY_keygen_init(context) != 1) {
        if (context != nullptr) EVP_PKEY_CTX_free(context);
        return {};
    }
    std::string curveValue{curve};
    OSSL_PARAM parameters[] = {
        OSSL_PARAM_construct_utf8_string(
            const_cast<char*>(OSSL_PKEY_PARAM_GROUP_NAME), curveValue.data(), 0U),
        OSSL_PARAM_construct_end()};
    EVP_PKEY* key = nullptr;
    if (EVP_PKEY_CTX_set_params(context, parameters) != 1
        || EVP_PKEY_generate(context, &key) != 1) {
        EVP_PKEY_CTX_free(context);
        if (key != nullptr) EVP_PKEY_free(key);
        return {};
    }
    EVP_PKEY_CTX_free(context);
    BIO* output = BIO_new(BIO_s_mem());
    if (output == nullptr || PEM_write_bio_PrivateKey(output, key, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        if (output != nullptr) BIO_free(output);
        EVP_PKEY_free(key);
        return {};
    }
    BUF_MEM* buffer = nullptr;
    BIO_get_mem_ptr(output, &buffer);
    std::string pem{buffer->data, buffer->length};
    BIO_free(output);
    EVP_PKEY_free(key);
    return pem;
}

TEST(JoseTest, Es256SignerProducesJoseSizedSignatureAndRejectsWrongCurve)
{
    const std::string p256 = generatedEcPrivateKey("prime256v1");
    const std::string p384 = generatedEcPrivateKey("secp384r1");
    ASSERT_FALSE(p256.empty());
    ASSERT_FALSE(p384.empty());

    auto signer = sec::Es256Signer::create(fnd::SecretString{p256}, "apple-key");
    ASSERT_TRUE(signer) << signer.error().internalDetail();
    auto jwt = signer->signJwt(R"({"sub":"client"})");
    ASSERT_TRUE(jwt);
    const auto secondDot = jwt->rfind('.');
    ASSERT_NE(secondDot, std::string::npos);
    auto signature = fnd::fromBase64Url(std::string_view{*jwt}.substr(secondDot + 1U));
    ASSERT_TRUE(signature);
    EXPECT_EQ(signature->size(), 64U);
    EXPECT_FALSE(sec::Es256Signer::create(
        fnd::SecretString{p384}, "wrong-curve"));
}

TEST(JoseTest, MlDsa65SignsCompactJwtOrFailsClosedWithoutProvider)
{
    EVP_PKEY_CTX* context = EVP_PKEY_CTX_new_from_name(nullptr, "ML-DSA-65", nullptr);
    if (context == nullptr) {
        EXPECT_FALSE(sec::MlDsa65Signer::create(fnd::SecretString{"invalid"}, "pqc-test"));
        GTEST_SKIP() << "ML-DSA-65 provider unavailable; PQC must not be enabled";
    }
    EVP_PKEY* key = nullptr;
    const bool generated = EVP_PKEY_keygen_init(context) == 1
        && EVP_PKEY_generate(context, &key) == 1;
    EVP_PKEY_CTX_free(context);
    ASSERT_TRUE(generated);
    ASSERT_NE(key, nullptr);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> keyOwner{key, EVP_PKEY_free};
    const std::unique_ptr<BIO, decltype(&BIO_free)> pem{BIO_new(BIO_s_mem()), BIO_free};
    ASSERT_TRUE(pem);
    ASSERT_EQ(PEM_write_bio_PrivateKey(pem.get(), key, nullptr, nullptr, 0, nullptr, nullptr), 1);
    BUF_MEM* buffer = nullptr;
    BIO_get_mem_ptr(pem.get(), &buffer);
    ASSERT_NE(buffer, nullptr);
    auto signer = sec::MlDsa65Signer::create(
        fnd::SecretString{std::string{buffer->data, buffer->length}}, "pqc-test");
    ASSERT_TRUE(signer);
    auto jwk = signer->publicJwkJson();
    ASSERT_TRUE(jwk);
    EXPECT_NE(jwk->find(R"("kty":"AKP")"), std::string::npos);
    EXPECT_NE(jwk->find(R"("alg":"ML-DSA-65")"), std::string::npos);
    EXPECT_EQ(jwk->find(R"("priv":)"), std::string::npos);
    const std::unique_ptr<BIO, decltype(&BIO_free)> publicPem{BIO_new(BIO_s_mem()), BIO_free};
    ASSERT_TRUE(publicPem);
    ASSERT_EQ(PEM_write_bio_PUBKEY(publicPem.get(), key), 1);
    BUF_MEM* publicBuffer = nullptr;
    BIO_get_mem_ptr(publicPem.get(), &publicBuffer);
    ASSERT_NE(publicBuffer, nullptr);
    auto retired = sec::mlDsa65PublicJwkJson(
        std::string_view{publicBuffer->data, publicBuffer->length}, "pqc-test");
    ASSERT_TRUE(retired);
    EXPECT_EQ(*retired, *jwk);
    EXPECT_FALSE(sec::mlDsa65PublicJwkJson(
        std::string_view{buffer->data, buffer->length}, "private-rejected"));
    EXPECT_FALSE(sec::mlDsa65PublicJwkJson(kTestRsaPublicKey, "wrong-algorithm"));
    auto jwt = signer->signJwt(R"({"sub":"test-identity","aud":"test-client"})");
    ASSERT_TRUE(jwt);
    const auto dot = jwt->rfind('.');
    ASSERT_NE(dot, std::string::npos);
    const auto sig = fnd::fromBase64Url(std::string_view{*jwt}.substr(dot + 1U));
    ASSERT_TRUE(sig);
    ASSERT_EQ(sig->size(), 3309U);
    std::vector<unsigned char> publicKey(1952U);
    std::size_t publicSize = 0U;
    ASSERT_EQ(EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY,
        publicKey.data(), publicKey.size(), &publicSize), 1);
    ASSERT_EQ(publicSize, publicKey.size());
    const auto encodedPublicKey = fnd::toBase64Url(std::as_bytes(std::span{publicKey}));
    EXPECT_NE(jwk->find(encodedPublicKey), std::string::npos);
    const std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> publicOnly{
        EVP_PKEY_new_raw_public_key_ex(nullptr, "ML-DSA-65", nullptr,
                                      publicKey.data(), publicKey.size()), EVP_PKEY_free};
    ASSERT_TRUE(publicOnly);
    const auto verify = [&](std::string_view input) {
        const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{
            EVP_MD_CTX_new(), EVP_MD_CTX_free};
        return ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, publicOnly.get()) == 1
            && EVP_DigestVerify(ctx.get(), reinterpret_cast<const unsigned char*>(sig->data()),
                sig->size(), reinterpret_cast<const unsigned char*>(input.data()), input.size()) == 1;
    };
    const std::string signingInput = jwt->substr(0U, dot);
    EXPECT_TRUE(verify(signingInput));
    std::string tampered = signingInput;
    tampered.back() = tampered.back() == 'A' ? 'B' : 'A';
    EXPECT_FALSE(verify(tampered));
    EXPECT_FALSE(sec::MlDsa65Signer::create(
        fnd::SecretString{generatedEcPrivateKey("prime256v1")}, "wrong-key"));
}

TEST(JoseTest, PqcSigningLatencyDistribution)
{
    using Clock = std::chrono::steady_clock;
    auto measure = [](auto& signer, std::string_view algorithm) {
        constexpr std::string_view payload = R"({"iss":"https://issuer.invalid","sub":"identity","aud":"client","nonce":"synthetic-test-nonce","iat":1786400000,"exp":1786400300})";
        for (int i = 0; i < 30; ++i) ASSERT_TRUE(signer.signJwt(payload));
        std::vector<double> samples;
        std::size_t jwtSize = 0;
        for (int i = 0; i < 300; ++i) {
            const auto start = Clock::now();
            auto jwt = signer.signJwt(payload);
            const auto elapsed = Clock::now() - start;
            ASSERT_TRUE(jwt);
            jwtSize = jwt->size();
            samples.push_back(std::chrono::duration<double, std::micro>(elapsed).count());
        }
        std::ranges::sort(samples);
        std::cout << "OPP signing benchmark " << algorithm << " samples=" << samples.size()
                  << " p50_us=" << samples[149] << " p95_us=" << samples[284]
                  << " p99_us=" << samples[296] << " jwt_bytes=" << jwtSize << '\n';
    };
    auto makePem = [](const char* algorithm) -> std::string {
        std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> context{
            EVP_PKEY_CTX_new_from_name(nullptr, algorithm, nullptr), EVP_PKEY_CTX_free};
        if (!context || EVP_PKEY_keygen_init(context.get()) != 1) return {};
        EVP_PKEY* rawKey = nullptr;
        if (EVP_PKEY_generate(context.get(), &rawKey) != 1) return {};
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key{rawKey, EVP_PKEY_free};
        std::unique_ptr<BIO, decltype(&BIO_free)> pem{BIO_new(BIO_s_mem()), BIO_free};
        if (!pem || PEM_write_bio_PrivateKey(pem.get(), key.get(), nullptr, nullptr, 0, nullptr, nullptr) != 1)
            return {};
        BUF_MEM* buffer = nullptr;
        BIO_get_mem_ptr(pem.get(), &buffer);
        if (!buffer) return {};
        return std::string{buffer->data, buffer->length};
    };
    auto pqcPem = makePem("ML-DSA-65");
    if (pqcPem.empty()) GTEST_SKIP() << "ML-DSA-65 provider unavailable";
    auto pqc = sec::MlDsa65Signer::create(fnd::SecretString{std::move(pqcPem)}, "benchmark-pqc");
    ASSERT_TRUE(pqc);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> rsaKey{
        EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(2048)), EVP_PKEY_free};
    ASSERT_TRUE(rsaKey);
    std::unique_ptr<BIO, decltype(&BIO_free)> pem{BIO_new(BIO_s_mem()), BIO_free};
    ASSERT_TRUE(pem);
    ASSERT_EQ(PEM_write_bio_PrivateKey(pem.get(), rsaKey.get(), nullptr, nullptr, 0, nullptr, nullptr), 1);
    BUF_MEM* buffer = nullptr;
    BIO_get_mem_ptr(pem.get(), &buffer);
    ASSERT_NE(buffer, nullptr);
    auto rsa = sec::RsaSha256Signer::create(
        fnd::SecretString{std::string{buffer->data, buffer->length}}, "benchmark-rsa");
    ASSERT_TRUE(rsa);
    measure(rsa.value(), "RS256");
    measure(pqc.value(), "ML-DSA-65");
}

TEST(JoseTest, ExportsPreviousPublicKeyAsPublishableJwk)
{
    auto jwk = sec::rsaPublicJwkJson(kTestRsaPublicKey, "previous-2026-08");
    ASSERT_TRUE(jwk.has_value());
    EXPECT_NE(jwk->find(R"("kid":"previous-2026-08")"), std::string::npos);
    EXPECT_NE(jwk->find(R"("alg":"RS256")"), std::string::npos);
    EXPECT_NE(jwk->find(R"("kty":"RSA")"), std::string::npos);
    EXPECT_EQ(jwk->find("PRIVATE"), std::string::npos);
}

TEST(JoseTest, RejectsInvalidPreviousVerificationKeys)
{
    EXPECT_FALSE(sec::rsaPublicJwkJson("not a key", "previous").has_value());
    EXPECT_FALSE(sec::rsaPublicJwkJson(kTestRsaPublicKey, "").has_value());
}

TEST(RandomTest, ReturnsTheRequestedNumberOfBytes)
{
    for (const std::size_t count : {std::size_t{0}, std::size_t{1}, std::size_t{32},
                                    std::size_t{1024}}) {
        const auto bytes = sec::randomBytes(count);
        ASSERT_TRUE(bytes.has_value()) << "count " << count;
        EXPECT_EQ(bytes.value().size(), count);
    }
}

// Not a statistical test of the generator, which is the provider's
// responsibility. This catches the specific catastrophic failure of a constant
// or zero-filled buffer being returned as "random".

TEST(RandomTest, SuccessiveCallsDifferAndAreNotAllZero)
{
    std::set<std::string> seen;
    for (int attempt = 0; attempt < 16; ++attempt) {
        const auto bytes = sec::randomBytes(32U);
        ASSERT_TRUE(bytes.has_value());

        const std::string hex = fnd::toHex(bytes.value());
        EXPECT_NE(hex, std::string(64U, '0'));
        EXPECT_TRUE(seen.insert(hex).second) << "repeated random output";
    }
}

TEST(RandomTest, TokenIsUrlSafeAndDerivedFromRequestedEntropy)
{
    const auto token = sec::randomTokenBase64Url(32U);
    ASSERT_TRUE(token.has_value());

    // 32 bytes -> 43 unpadded base64url characters.
    EXPECT_EQ(token.value().size(), 43U);
    EXPECT_EQ(token.value().find('+'), std::string::npos);
    EXPECT_EQ(token.value().find('/'), std::string::npos);
    EXPECT_EQ(token.value().find('='), std::string::npos);
}

TEST(RandomTest, RejectsAnImpossiblyLargeRequest)
{
    const auto bytes = sec::randomBytes(static_cast<std::size_t>(-1));
    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error().code(), fnd::ErrorCode::InvalidArgument);
}

// FIPS 180-4 test vectors.

TEST(HashTest, Sha256MatchesKnownVectors)
{
    const auto empty = sec::sha256(std::string_view{""});
    ASSERT_TRUE(empty.has_value());
    EXPECT_EQ(fnd::toHex(empty.value()),
              "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");

    const auto abc = sec::sha256(std::string_view{"abc"});
    ASSERT_TRUE(abc.has_value());
    EXPECT_EQ(fnd::toHex(abc.value()),
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(HashTest, HmacSha256MatchesKnownVector)
{
    const fnd::SecretString key{"key"};
    const auto digest = sec::hmacSha256(key, "The quick brown fox jumps over the lazy dog");

    ASSERT_TRUE(digest.has_value());
    EXPECT_EQ(fnd::toHex(*digest),
              "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8");
}

TEST(HashTest, HmacSha256RejectsAnEmptyKey)
{
    const fnd::SecretString key;
    const auto digest = sec::hmacSha256(key, "data");

    ASSERT_FALSE(digest.has_value());
    EXPECT_EQ(digest.error().code(), fnd::ErrorCode::InvalidArgument);
}

TEST(HashTest, Sha256IsDeterministicAndSizeCorrect)
{
    const auto first = sec::sha256(std::string_view{"openproof protocol"});
    const auto second = sec::sha256(std::string_view{"openproof protocol"});

    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(first.value(), second.value());
    EXPECT_EQ(first.value().size(), 32U);
}

TEST(HashTest, Sha256DiffersForDifferentInput)
{
    const auto left = sec::sha256(std::string_view{"a"});
    const auto right = sec::sha256(std::string_view{"b"});

    ASSERT_TRUE(left.has_value());
    ASSERT_TRUE(right.has_value());
    EXPECT_NE(left.value(), right.value());
}

TEST(ConstantTimeEqualsTest, MatchesOnlyIdenticalContent)
{
    EXPECT_TRUE(sec::constantTimeEquals(std::string_view{"token"}, std::string_view{"token"}));
    EXPECT_FALSE(sec::constantTimeEquals(std::string_view{"token"}, std::string_view{"tokeN"}));
    EXPECT_FALSE(sec::constantTimeEquals(std::string_view{"token"}, std::string_view{"token "}));
}

TEST(ConstantTimeEqualsTest, TreatsEmptyInputsConsistently)
{
    EXPECT_TRUE(sec::constantTimeEquals(std::string_view{""}, std::string_view{""}));
    EXPECT_FALSE(sec::constantTimeEquals(std::string_view{""}, std::string_view{"x"}));
}

TEST(ConstantTimeEqualsTest, ComparesByteSpans)
{
    const std::vector<std::byte> left{std::byte{1}, std::byte{2}};
    const std::vector<std::byte> right{std::byte{1}, std::byte{2}};
    const std::vector<std::byte> different{std::byte{1}, std::byte{3}};

    EXPECT_TRUE(sec::constantTimeEquals(left, right));
    EXPECT_FALSE(sec::constantTimeEquals(left, different));
}

// A digest comparison is the canonical place where an ordinary == leaks the
// expected value one byte at a time.

TEST(ConstantTimeEqualsTest, ComparesDigests)
{
    const auto expected = sec::sha256(std::string_view{"session-token"});
    const auto presented = sec::sha256(std::string_view{"session-token"});
    const auto wrong = sec::sha256(std::string_view{"other-token"});

    ASSERT_TRUE(expected.has_value());
    ASSERT_TRUE(presented.has_value());
    ASSERT_TRUE(wrong.has_value());

    EXPECT_TRUE(sec::constantTimeEquals(expected.value(), presented.value()));
    EXPECT_FALSE(sec::constantTimeEquals(expected.value(), wrong.value()));
}

TEST(AeadTest, RoundTripsWithAssociatedDataAndRejectsTampering)
{
    auto key = sec::AeadKey::create(
        fnd::SecretString{"0123456789abcdef0123456789abcdef"});
    ASSERT_TRUE(key.has_value());
    auto envelope = sec::sealAes256Gcm(
        key.value(), fnd::SecretString{"credential-secret"}, "identity-1");
    ASSERT_TRUE(envelope.has_value());
    auto opened = sec::openAes256Gcm(key.value(), envelope.value(), "identity-1");
    ASSERT_TRUE(opened.has_value());
    EXPECT_EQ(opened->expose(), "credential-secret");
    EXPECT_FALSE(sec::openAes256Gcm(key.value(), envelope.value(), "identity-2"));
    envelope->back() ^= std::byte{0x01};
    EXPECT_FALSE(sec::openAes256Gcm(key.value(), envelope.value(), "identity-1"));
}

TEST(AeadTest, ComparesKeyMaterialWithoutExposingIt)
{
    auto first = sec::AeadKey::create(
        fnd::SecretString{"0123456789abcdef0123456789abcdef"});
    auto same = sec::AeadKey::create(
        fnd::SecretString{"0123456789abcdef0123456789abcdef"});
    auto different = sec::AeadKey::create(
        fnd::SecretString{"fedcba9876543210fedcba9876543210"});
    ASSERT_TRUE(first && same && different);
    EXPECT_TRUE(first->matches(same.value()));
    EXPECT_FALSE(first->matches(different.value()));
}

}
