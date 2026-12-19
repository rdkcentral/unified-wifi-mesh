#include <gtest/gtest.h>
#include <cstdio>
#include <iomanip>
#include <memory>
#include <string>
#include <unistd.h>

#include <cjson/cJSON.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#include "em_crypto.h"
#include "test_utils.h"
#include "util.h"

class EmCryptoTests : public ::testing::Test {
protected:
    static void SetUpTestSuite()
    {
        // Print OpenSSL Version Information
        printf("OpenSSL Version: %s\n", OpenSSL_version(OPENSSL_VERSION));
        printf("OpenSSL Version Number: 0x%lx\n", OPENSSL_VERSION_NUMBER);
    }

    void SetUp() override
    {

    }

    void TearDown() override
    {
    }

    // CONSTANTS

    const std::string basic_base64_test_str = "Hello+Mesh/World";

    /*
    JWS Data fetched from EasyConnect 4.2.2 (Figures 13, 14, and 15)
    */
    const std::string test_jws_body_data = util::remove_whitespace(R"({
        "groups":
        [
            {"groupId":"home","netRole":"sta"},
            {"groupId":"cottage","netRole":"sta"}
        ],
        "netAccessKey":
        {
            "kty":"EC",
            "crv":"P-256",
            "x":"Xj-zV2iEiH8XwyA9ijpsL6xyLvDiIBthrHO8ZVxwmpA",
            "y":"LUsDBmn7nv-LCnn6fBoXKsKpLGJiVpY_knTckGgsgeU"
        },
        "expiry":"2019-01-31T22:00:00+02:00"
    })");

    // Taken from "netAccessKey" above
    // These are the same as the Protocol Key in EasyConnect Appendix B.1 (Responder Values)
    const std::string test_sig_curve = "P-256";
    const std::string test_sig_x = "Xj-zV2iEiH8XwyA9ijpsL6xyLvDiIBthrHO8ZVxwmpA";
    const std::string test_sig_y = "LUsDBmn7nv-LCnn6fBoXKsKpLGJiVpY_knTckGgsgeU";
    // Taken Specifically from Appendix B.1
    const std::vector<uint8_t> test_priv_proto_key = {
        0xf7, 0x98, 0xed, 0x2e, 0x19, 0x28, 0x6f, 0x6a, 0x6e, 0xfe, 0x21,
        0x0b, 0x18, 0x63, 0xba, 0xdb, 0x99, 0xaf, 0x2a, 0x14, 0xb4, 0x97,
        0x63, 0x4d, 0xbf, 0xd2, 0xa9, 0x73, 0x94, 0xfb, 0x5a, 0xa5};

    const std::string test_enc_jws_body =
        "eyJncm91cHMiOlt7Imdyb3VwSWQiOiJob21lIiwibmV0Um9sZSI6InN0YSJ9LHsiZ3JvdXBJZCI6ImNvdHRh"
        "Z2UiLCJuZXRSb2xlIjoic3RhIn1dLCJuZXRBY2Nlc3NLZXkiOnsia3R5IjoiRUMiLCJjcnYiOiJQLTI1NiIs"
        "IngiOiJYai16VjJpRWlIOFh3eUE5aWpwc0w2eHlMdkRpSUJ0aHJITzhaVnh3bXBBIiwieSI6IkxVc0RCbW43"
        "bnYtTENubjZmQm9YS3NLcExHSmlWcFlfa25UY2tHZ3NnZVUifSwiZXhwaXJ5IjoiMjAxOS0wMS0zMVQyMjow"
        "MDowMCswMjowMCJ9";

    const std::string test_jws_header_data = util::remove_whitespace(R"({
        "typ":"dppCon",
        "kid":"kMcegDBPmNZVakAsBZOzOoCsvQjkr_nEAp9uF-EDmVE",
        "alg":"ES256"
    })");

    const std::string test_jws_header = "eyJ0eXAiOiJkcHBDb24iLCJraWQiOiJrTWNlZ0RCUG1OWlZha0FzQlpPek"
                                        "9vQ3N2UWprcl9uRUFwOXVGLUVEbVZFIiwiYWxnIjoiRVMyNTYifQ";

    const std::string jws_sig =
        "8fJSNCpDjv5BEFfmlqEbBNTaHx2L6c_22Uvr9KYjtAw88VfvEUWiruECUSJCUVFqv1yDEE4RJVdTIw3aUDhlMw";
};

TEST_F(EmCryptoTests, Base64UrlDecode)
{
    std::string test_data = "SGVsbG8rTWVzaC9Xb3JsZA";
    auto data = em_crypto_t::base64url_decode(test_data);
    EXPECT_NE(data, std::nullopt);
    EXPECT_EQ(data->size(), basic_base64_test_str.length());
    EXPECT_EQ(std::string(reinterpret_cast<char *>(data->data())), basic_base64_test_str);
}

TEST_F(EmCryptoTests, Base64UrlEncode)
{
    std::string result = em_crypto_t::base64url_encode(basic_base64_test_str);
    EXPECT_EQ(result, "SGVsbG8rTWVzaC9Xb3JsZA");
}

TEST_F(EmCryptoTests, Base64Decode)
{
    std::string test_data = "SGVsbG8rTWVzaC9Xb3JsZA==";
    auto data = em_crypto_t::base64url_decode(test_data);
    EXPECT_NE(data, std::nullopt);
    EXPECT_EQ(data->size(), basic_base64_test_str.length());
    EXPECT_EQ(std::string(reinterpret_cast<char *>(data->data())), basic_base64_test_str);
}

TEST_F(EmCryptoTests, Base64Encode)
{
    std::string result = em_crypto_t::base64_encode(basic_base64_test_str);
    EXPECT_EQ(result, "SGVsbG8rTWVzaC9Xb3JsZA==");
}

TEST_F(EmCryptoTests, EncodeJWSHeader)
{
    cJSON *jws_header = cJSON_Parse(test_jws_header_data.c_str());
    EXPECT_NE(jws_header, nullptr);

    char *jws_cstr = cJSON_PrintUnformatted(jws_header);
    std::string jws_str(jws_cstr);
    free(jws_cstr);
    cJSON_Delete(jws_header);
    std::string result = em_crypto_t::base64url_encode(jws_str);

    EXPECT_EQ(result, test_jws_header);
}

TEST_F(EmCryptoTests, EncodeJWSPayload)
{
    cJSON *jws_body = cJSON_Parse(test_jws_body_data.c_str());
    EXPECT_NE(jws_body, nullptr);

    char *jws_cstr = cJSON_PrintUnformatted(jws_body);
    std::string jws_str(jws_cstr);
    free(jws_cstr);
    cJSON_Delete(jws_body);
    std::string result = em_crypto_t::base64url_encode(jws_str);

    EXPECT_EQ(result, test_enc_jws_body);
}

TEST_F(EmCryptoTests, DecodeJWSHeader)
{
    auto data = em_crypto_t::base64url_decode(test_jws_header);
    EXPECT_NE(data, std::nullopt);
    EXPECT_EQ(data->size(), test_jws_header_data.length());
    EXPECT_EQ(std::string(reinterpret_cast<char *>(data->data())), test_jws_header_data);
}

TEST_F(EmCryptoTests, DecodeJWSPayload)
{
    auto data = em_crypto_t::base64url_decode(test_enc_jws_body);
    EXPECT_NE(data, std::nullopt);
    EXPECT_EQ(data->size(), test_jws_body_data.length());
    EXPECT_EQ(std::string(reinterpret_cast<char *>(data->data())), test_jws_body_data);
}

TEST_F(EmCryptoTests, SignJWSConnector)
{

    const auto sig_x = em_crypto_t::base64url_decode(test_sig_x);
    ASSERT_NE(sig_x, std::nullopt);
    const auto sig_y = em_crypto_t::base64url_decode(test_sig_y);
    ASSERT_NE(sig_y, std::nullopt);

    const auto opt_test = std::make_optional<std::vector<uint8_t>>(test_priv_proto_key);

    int nid = EC_curve_nist2nid(test_sig_curve.c_str());
    ASSERT_EQ(nid, NID_X9_62_prime256v1) << "Invalid curve name for test";

    scoped_ec_group curv_group(EC_GROUP_new_by_curve_name(nid));
    scoped_ssl_key signing_key(em_crypto_t::create_ec_key_from_coordinates(curv_group.get(), *sig_x, *sig_y, opt_test));
    ASSERT_NE(signing_key.get(), nullptr);

    printf("Signing Key\n");
    #if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if (EVP_PKEY_print_public_fp(stdout, signing_key.get(), 0, NULL) < 1) {
        auto err = ERR_get_error();
        printf("Failed to print public key: %s\n", ERR_error_string(err, NULL));
    }
    if (EVP_PKEY_print_private_fp(stdout, signing_key.get(), 0, NULL) < 1) {
        auto err = ERR_get_error();
        printf("Failed to print private key: %s\n", ERR_error_string(err, NULL));
    }
#else
    // Convert EC_KEY to EVP_PKEY
    EVP_PKEY* pkey = EVP_PKEY_new();
    if (pkey == NULL) {
        auto err = ERR_get_error();
        printf("Failed to create EVP_PKEY: %s\n", ERR_error_string(err, NULL));
        return;
    }
    
    if (EVP_PKEY_set1_EC_KEY(pkey, signing_key.get()) != 1) {
        auto err = ERR_get_error();
        EVP_PKEY_free(pkey);
        ASSERT_TRUE(false) << "Failed to assign EC_KEY to EVP_PKEY: " << ERR_error_string(err, NULL); 
    }
    
    // Use BIO
    BIO *bio = BIO_new_fp(stdout, BIO_NOCLOSE);
    if (bio == NULL) {
        auto err = ERR_get_error();
        EVP_PKEY_free(pkey);
        ASSERT_TRUE(false) << "Failed to create BIO: " << ERR_error_string(err, NULL); 
    }
    
    if (EVP_PKEY_print_public(bio, pkey, 0, NULL) < 1) {
        auto err = ERR_get_error();
        printf("Failed to print public key: %s\n", ERR_error_string(err, NULL));
    }
    
    if (EVP_PKEY_print_private(bio, pkey, 0, NULL) < 1) {
        auto err = ERR_get_error();
        printf("Failed to print private key: %s\n", ERR_error_string(err, NULL));
    }
    
    BIO_free(bio);
    EVP_PKEY_free(pkey); 
#endif


    // Get JWS Header and Payload as Strings
    cJSON *jws_header = cJSON_Parse(test_jws_header_data.c_str());
    EXPECT_NE(jws_header, nullptr);

    cJSON *jws_body = cJSON_Parse(test_jws_body_data.c_str());
    EXPECT_NE(jws_body, nullptr);

    char *jws_header_cstr = cJSON_PrintUnformatted(jws_header);
    std::string jws_header_str(jws_header_cstr);
    free(jws_header_cstr);
    cJSON_Delete(jws_header);

    char *jws_body_cstr = cJSON_PrintUnformatted(jws_body);
    std::string jws_body_str(jws_body_cstr);
    free(jws_body_cstr);
    cJSON_Delete(jws_body);

    // Convert strings to base64url encoding
    std::string jws_header_enc = em_crypto_t::base64url_encode(jws_header_str);
    std::string jws_body_enc = em_crypto_t::base64url_encode(jws_body_str);

    // Concatenate using standard seperator and sign
    std::string data = jws_header_enc + "." + jws_body_enc;
    std::vector<uint8_t> data_vec(data.begin(), data.end());

    // JWS Signature (sig)
    auto sig = em_crypto_t::sign_data_ecdsa(data_vec, signing_key.get(), EVP_sha256());
    ASSERT_NE(sig, std::nullopt) << "Failed to sign data, 'sig' could not be generated";

    // Verify that the signature was generated correctly.
    bool did_verify = em_crypto_t::verify_signature(data_vec, *sig, signing_key.get(), EVP_sha256());
    EXPECT_TRUE(did_verify) << "Failed to verify signature (sig)";
}

// Test case for key generation with different curves
TEST_F(EmCryptoTests, GenerateEcKeyWithDifferentCurves)
{
    // Test with different curves
    int curves[] = {NID_secp256k1, NID_secp384r1, NID_secp521r1};
    const char *curve_names[] = {"secp256k1", "secp384r1", "secp521r1"};

    for (int i = 0; i < 3; i++) {
        // Generate key
        scoped_ssl_key key(em_crypto_t::generate_ec_key(curves[i]));
        ASSERT_NE(key.get(), nullptr) << "Could not generate key for " << curve_names[i];

        // Get key group
        scoped_ec_group group(em_crypto_t::get_key_group(key.get()));
        ASSERT_NE(group.get(), nullptr) << "Could not get key group for " << curve_names[i];

        int curve_nid = EC_GROUP_get_curve_name(group.get());
        EXPECT_EQ(curve_nid, curves[i]) << "Generated key has wrong curve for " << curve_names[i];

        // Get private key
        scoped_bn priv(em_crypto_t::get_priv_key_bn(key.get()));
        ASSERT_NE(priv.get(), nullptr) << "Could not get private key for " << curve_names[i];

        // Get public key point
        scoped_ec_point pub(em_crypto_t::get_pub_key_point(key.get(), group.get()));
        ASSERT_NE(pub.get(), nullptr) << "Could not get public key point for " << curve_names[i];
    }
}

// Test case for key components consistency
TEST_F(EmCryptoTests, KeyComponentsConsistency)
{
    // Generate a key for testing
    scoped_ssl_key key(em_crypto_t::generate_ec_key(NID_secp256k1));
    ASSERT_NE(key.get(), nullptr) << "Could not generate key";

    // Create BN_CTX for calculations - this helps manage internal allocations
    BN_CTX* bn_ctx = BN_CTX_new();
    ASSERT_NE(bn_ctx, nullptr) << "Could not create BN_CTX";

    BN_CTX_start(bn_ctx);

    // Get components
    scoped_ec_group group(em_crypto_t::get_key_group(key.get()));
    ASSERT_NE(group.get(), nullptr) << "Could not get key group";

    scoped_bn priv(em_crypto_t::get_priv_key_bn(key.get()));
    ASSERT_NE(priv.get(), nullptr) << "Could not get private key";

    scoped_ec_point pub(em_crypto_t::get_pub_key_point(key.get(), group.get()));
    ASSERT_NE(pub.get(), nullptr) << "Could not get public key point";

    // Verify private key can generate the same public key point
    scoped_ec_point computed_pub(EC_POINT_new(group.get()));
    ASSERT_NE(computed_pub.get(), nullptr) << "Could not create new EC_POINT";

    ASSERT_TRUE(
        EC_POINT_mul(group.get(), computed_pub.get(), priv.get(), nullptr, nullptr, bn_ctx))
        << "Could not compute public key from private key";

    // Compare the public key points
    EXPECT_EQ(EC_POINT_cmp(group.get(), pub.get(), computed_pub.get(), bn_ctx), 0)
        << "Computed public key doesn't match the original";

    // End BN_CTX to free temporary BIGNUMs
    BN_CTX_end(bn_ctx); 
    BN_CTX_free(bn_ctx);
}


TEST_F(EmCryptoTests, ECKeyDERSerialization)
{
    // Generate a key for testing
    scoped_ssl_key key(em_crypto_t::generate_ec_key(NID_secp256k1));
    ASSERT_NE(key.get(), nullptr) << "Could not generate key";

    std::string base64_der = em_crypto_t::ec_key_to_base64_der(key.get());
    ASSERT_FALSE(base64_der.empty()) << "Could not convert key to base64 DER";

    scoped_ssl_key new_key(em_crypto_t::ec_key_from_base64_der(base64_der));
    ASSERT_NE(new_key.get(), nullptr) << "Could not read key from base64 DER";

    // Get new components
    scoped_ec_group new_group(em_crypto_t::get_key_group(new_key.get()));
    ASSERT_NE(new_group.get(), nullptr) << "Could not get key group";
    int curve_nid = EC_GROUP_get_curve_name(new_group.get());
    EXPECT_EQ(curve_nid, NID_secp256k1) << "Read key has wrong curve";
    scoped_ec_point new_pub(em_crypto_t::get_pub_key_point(new_key.get(), new_group.get()));
    ASSERT_NE(new_pub.get(), nullptr) << "Could not get public key point";

    // Get original components

    scoped_ec_group orig_group(em_crypto_t::get_key_group(key.get()));
    ASSERT_NE(orig_group.get(), nullptr) << "Could not get original key group";

    scoped_ec_point orig_pub(em_crypto_t::get_pub_key_point(key.get(), orig_group.get()));
    ASSERT_NE(orig_pub.get(), nullptr) << "Could not get original public key point";

    // Compare the public key points
    EXPECT_EQ(EC_POINT_cmp(new_group.get(), new_pub.get(), orig_pub.get(), nullptr), 0)
        << "Computed public key doesn't match the original after serialization/deserialization";
}

TEST_F(EmCryptoTests, ECKeyDERForwardReverseSerialization)
{
    // Generate a key for testing
    scoped_ssl_key key(em_crypto_t::generate_ec_key(NID_secp256k1));
    ASSERT_NE(key.get(), nullptr) << "Could not generate key";

    std::string base64_der = em_crypto_t::ec_key_to_base64_der(key.get());
    ASSERT_FALSE(base64_der.empty()) << "Could not convert key to base64 DER";

    scoped_ssl_key new_key(em_crypto_t::ec_key_from_base64_der(base64_der));
    ASSERT_NE(new_key.get(), nullptr) << "Could not read key from base64 DER";

    std::string new_base64_der = em_crypto_t::ec_key_to_base64_der(new_key.get());
    ASSERT_FALSE(new_base64_der.empty()) << "Could not convert new key to base64 DER";

    // Compare the original and new base64 DER strings
    EXPECT_EQ(base64_der, new_base64_der) << "Base64 DER serialization did not match after forward and reverse serialization";
}


// Test case for key serialization
/* em_crypto_t::ec_key_from_base64_der(): size limit of the key[1024] decode buffer.
 * EVP_DecodeBlock writes 3 bytes per 4 input characters (padding included), so text of 1364 characters (1023 bytes) fits and
 * 1368 characters (1026 bytes) does not. Every oversized input starts with a valid P-256 SubjectPublicKeyInfo followed by zero
 * bytes: d2i ignores trailing data, so without the length check the overflowing call would still return a key, and a
 * rejection (nullptr) can only come from the guard. */
namespace {
const char kB64DerP256[] =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfi4ngvFDIPISdjfAvEwz2hXl+mHF2EotsYx26e5S8SDCn3aoxYpsiPPqIzTKToDEiZekhEwuB4KtDEzU2WWfdw==";

/* base64 of the 91 byte DER followed by zero bytes up to total_bytes */
std::string B64DerPadded(size_t total_bytes)
{
    std::string in(kB64DerP256);
    std::vector<uint8_t> der(in.size());
    int n = EVP_DecodeBlock(der.data(), reinterpret_cast<const uint8_t *>(in.c_str()), static_cast<int>(in.size()));
    EXPECT_EQ(n - 2, 91);                              /* two '=' characters */
    der.resize(91);
    der.resize(total_bytes, 0);
    std::vector<uint8_t> out((total_bytes + 2) / 3 * 4 + 1);
    int m = EVP_EncodeBlock(out.data(), der.data(), static_cast<int>(der.size()));
    return std::string(reinterpret_cast<char *>(out.data()), static_cast<size_t>(m));
}
} // namespace

TEST(EmCryptoEcKeyFromBase64DerTests, ValidKeyStillDecodes)
{
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(kB64DerP256));
    EXPECT_NE(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, InputThatJustFitsTheBufferIsAccepted)
{
    std::string text = B64DerPadded(1023);             /* 1364 characters, no padding */
    ASSERT_EQ(text.size(), 1364u);
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_NE(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, InputOneBlockOverTheBufferIsRejected)
{
    std::string text = B64DerPadded(1026);             /* 1368 characters */
    ASSERT_EQ(text.size(), 1368u);
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_EQ(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, PaddedInputWhosePayloadIs1024BytesIsRejected)
{
    std::string text = B64DerPadded(1024);             /* 1368 characters ending in "==": the decoder still writes 1026 bytes */
    ASSERT_EQ(text.size(), 1368u);
    ASSERT_EQ(text.substr(text.size() - 2), "==");
    scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
    EXPECT_EQ(key.get(), nullptr);
}

TEST(EmCryptoEcKeyFromBase64DerTests, LargeInputsAreRejected)
{
    const size_t sizes[] = { 1032, 1536, 3000, 100002 };
    for (size_t bytes : sizes) {
        std::string text = B64DerPadded(bytes);
        scoped_ssl_key key(em_crypto_t::ec_key_from_base64_der(text));
        EXPECT_EQ(key.get(), nullptr) << text.size() << " characters";
    }
}

TEST_F(EmCryptoTests, KeySerialization)
{
    // Generate a key for testing
    scoped_ssl_key key(em_crypto_t::generate_ec_key(NID_secp256k1));
    ASSERT_NE(key.get(), nullptr) << "Could not generate key";

    // Serialize the key to PEM format
    scoped_bio bio(BIO_new(BIO_s_mem()));
    ASSERT_NE(bio.get(), nullptr) << "Could not create BIO";

#if OPENSSL_VERSION_NUMBER < 0x30000000L
    ASSERT_TRUE(PEM_write_bio_ECPrivateKey(bio.get(), key.get(), NULL, NULL, 0, NULL, NULL))
        << "Could not write EC key to PEM";
#else
    ASSERT_TRUE(PEM_write_bio_PrivateKey(bio.get(), key.get(), NULL, NULL, 0, NULL, NULL))
        << "Could not write EVP key to PEM";
#endif

    // Get the private key as a BIGNUM for comparison
    scoped_bn orig_priv(em_crypto_t::get_priv_key_bn(key.get()));
    ASSERT_NE(orig_priv.get(), nullptr) << "Could not get original private key";

    // Convert BIGNUM to hex string
    scoped_buff orig_priv_hex(reinterpret_cast<uint8_t *>(BN_bn2hex(orig_priv.get())));
    ASSERT_NE(orig_priv_hex.get(), nullptr) << "Could not convert original private key to hex";

    // Get the serialized data
    BUF_MEM *mem = NULL;
    BIO_get_mem_ptr(bio.get(), &mem);
    std::string pem_data(mem->data, mem->length);

    // Reset resources before creating new ones
    key.reset();
    bio.reset();

    // Deserialize the key
    bio.reset(BIO_new_mem_buf(pem_data.c_str(), static_cast<int>(pem_data.length())));
    ASSERT_NE(bio.get(), nullptr) << "Could not create BIO for reading PEM";

#if OPENSSL_VERSION_NUMBER < 0x30000000L
    key.reset(PEM_read_bio_ECPrivateKey(bio.get(), NULL, NULL, NULL));
#else
    key.reset(PEM_read_bio_PrivateKey(bio.get(), NULL, NULL, NULL));
#endif

    ASSERT_NE(key.get(), nullptr) << "Could not read key from PEM";

    // Get the private key and convert to hex for comparison
    scoped_bn new_priv(em_crypto_t::get_priv_key_bn(key.get()));
    ASSERT_NE(new_priv.get(), nullptr) << "Could not get deserialized private key";

    scoped_buff new_priv_hex(reinterpret_cast<uint8_t *>(BN_bn2hex(new_priv.get())));
    ASSERT_NE(new_priv_hex.get(), nullptr) << "Could not convert deserialized private key to hex";

    // Compare the private keys
    EXPECT_STREQ(reinterpret_cast<char *>(orig_priv_hex.get()),
                 reinterpret_cast<char *>(new_priv_hex.get()))
        << "Deserialized private key doesn't match the original";
}

// Test case for key components consistency
TEST_F(EmCryptoTests, TestKeyReading)
{
    // Generate a unique temporary file path using mkstemp
    char key_tmp_path[] = "/tmp/testing_key.pemXXXXXX";
    int tmp_fd = mkstemp(key_tmp_path);
    ASSERT_NE(tmp_fd, -1) << "Could not create temporary file";
    close(tmp_fd);

    // Ensure the file is removed at the end of the test, even if an ASSERT fires
    struct PemFileGuard {
        const char *path;
        ~PemFileGuard() { std::remove(path); }
    } guard{key_tmp_path};

    // Generate a key and write it to a PEM file for reading back
    scoped_ssl_key generated(em_crypto_t::generate_ec_key(NID_secp256k1));
    ASSERT_NE(generated.get(), nullptr) << "Could not generate key";
    ASSERT_TRUE(em_crypto_t::write_keypair_to_pem(generated.get(), key_tmp_path))
        << "Could not write key to PEM file";

    scoped_ssl_key key(em_crypto_t::read_keypair_from_pem(key_tmp_path));
    ASSERT_NE(key.get(), nullptr) << "Could not read key from PEM";
    // Get components
    scoped_ec_group group(em_crypto_t::get_key_group(key.get()));
    ASSERT_NE(group.get(), nullptr) << "Could not get key group";

    // Check NID
    int curve_nid = EC_GROUP_get_curve_name(group.get());
    EXPECT_EQ(curve_nid, NID_secp256k1) << "Read key has wrong curve";

    scoped_bn priv(em_crypto_t::get_priv_key_bn(key.get()));
    ASSERT_NE(priv.get(), nullptr) << "Could not get private key";
    scoped_ec_point pub(em_crypto_t::get_pub_key_point(key.get(), group.get()));
    ASSERT_NE(pub.get(), nullptr) << "Could not get public key point";
    // Verify private key can generate the same public key point
    scoped_ec_point computed_pub(EC_POINT_new(group.get()));
    ASSERT_NE(computed_pub.get(), nullptr) << "Could not create new EC_POINT";
    ASSERT_TRUE(
        EC_POINT_mul(group.get(), computed_pub.get(), priv.get(), nullptr, nullptr, nullptr))
        << "Could not compute public key from private key";
    // Compare the public key points
    EXPECT_EQ(EC_POINT_cmp(group.get(), pub.get(), computed_pub.get(), nullptr), 0)
        << "Computed public key doesn't match the original";
}

TEST_F(EmCryptoTests, AESKeyWrap)
{
    // Test AES-128 Key Wrap with known test vectors from RFC 3394
    uint8_t kek_128[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                           0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    
    uint8_t plaintext[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                             0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    
    // Expected result from RFC 3394 Section 4.1 (with default IV)
    uint8_t expected_wrapped[24] = {0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
                                    0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
                                    0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5};
    
    uint8_t wrapped[24];
    uint32_t wrapped_len = 0;
    
    // Test successful wrapping
    uint8_t result = em_crypto_t::aes_key_wrap(kek_128, 16, plaintext, 16, wrapped, &wrapped_len);
    EXPECT_EQ(result, 1) << "AES key wrap should succeed";
    EXPECT_EQ(wrapped_len, 24) << "Wrapped length should be plaintext length + 8";
    EXPECT_EQ(memcmp(wrapped, expected_wrapped, 24), 0) << "Wrapped result should match RFC 3394 test vector";
    
    // Test AES-256 Key Wrap
    uint8_t kek_256[32];
    for (int i = 0; i < 32; i++) {
        kek_256[i] = static_cast<uint8_t>(i);
    }
    
    uint8_t plaintext_256[32];
    for (int i = 0; i < 32; i++) {
        plaintext_256[i] = static_cast<uint8_t>(0xFF - i);
    }
    
    uint8_t wrapped_256[40];
    uint32_t wrapped_len_256 = 0;
    
    result = em_crypto_t::aes_key_wrap(kek_256, 32, plaintext_256, 32, wrapped_256, &wrapped_len_256);
    EXPECT_EQ(result, 1) << "AES-256 key wrap should succeed";
    EXPECT_EQ(wrapped_len_256, 40) << "AES-256 wrapped length should be 40 bytes";
    
    // Test error conditions
    uint32_t error_len = 0;
    
    // Invalid KEK length
    result = em_crypto_t::aes_key_wrap(kek_128, 15, plaintext, 16, wrapped, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with invalid KEK length";
    
    // Invalid plaintext length (not multiple of 8)
    result = em_crypto_t::aes_key_wrap(kek_128, 16, plaintext, 15, wrapped, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with plaintext length not multiple of 8";
    
    // Plaintext too short
    result = em_crypto_t::aes_key_wrap(kek_128, 16, plaintext, 8, wrapped, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with plaintext length < 16";
}

TEST_F(EmCryptoTests, AESKeyUnwrap)
{
    // Test AES-128 Key Unwrap with known test vectors from RFC 3394
    uint8_t kek_128[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                           0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F};
    
    uint8_t wrapped[24] = {0x1F, 0xA6, 0x8B, 0x0A, 0x81, 0x12, 0xB4, 0x47,
                           0xAE, 0xF3, 0x4B, 0xD8, 0xFB, 0x5A, 0x7B, 0x82,
                           0x9D, 0x3E, 0x86, 0x23, 0x71, 0xD2, 0xCF, 0xE5};
    
    // Expected unwrapped result from RFC 3394
    uint8_t expected_plaintext[16] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                                      0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF};
    
    uint8_t unwrapped[24];  // Buffer needs to be at least as large as wrapped input
    uint32_t unwrapped_len = 0;
    
    // Test successful unwrapping
    uint8_t result = em_crypto_t::aes_key_unwrap(kek_128, 16, wrapped, 24, unwrapped, &unwrapped_len);
    EXPECT_EQ(result, 1) << "AES key unwrap should succeed";
    EXPECT_EQ(unwrapped_len, 16) << "Unwrapped length should be wrapped length - 8";
    EXPECT_EQ(memcmp(unwrapped, expected_plaintext, 16), 0) << "Unwrapped result should match original plaintext";
    
    // Test round-trip (wrap then unwrap)
    uint8_t original[32];
    for (int i = 0; i < 32; i++) {
        original[i] = static_cast<uint8_t>(0xAA + (i % 16));
    }
    
    uint8_t kek[24] = {0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
                       0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A,
                       0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A, 0x5A};
    
    uint8_t wrapped_roundtrip[40];
    uint32_t wrapped_roundtrip_len = 0;
    uint8_t unwrapped_roundtrip[40];  // Buffer needs to be at least as large as wrapped input
    uint32_t unwrapped_roundtrip_len = 0;
    
    // Wrap
    result = em_crypto_t::aes_key_wrap(kek, 24, original, 32, wrapped_roundtrip, &wrapped_roundtrip_len);
    EXPECT_EQ(result, 1) << "Round-trip wrap should succeed";
    
    // Unwrap
    result = em_crypto_t::aes_key_unwrap(kek, 24, wrapped_roundtrip, wrapped_roundtrip_len, 
                                         unwrapped_roundtrip, &unwrapped_roundtrip_len);
    EXPECT_EQ(result, 1) << "Round-trip unwrap should succeed";
    EXPECT_EQ(unwrapped_roundtrip_len, 32) << "Round-trip unwrapped length should match original";
    EXPECT_EQ(memcmp(unwrapped_roundtrip, original, 32), 0) << "Round-trip should preserve data";
    
    // Test error conditions
    uint32_t error_len = 0;
    uint8_t error_buffer[24];  // Separate buffer for error tests
    
    // Invalid KEK length
    result = em_crypto_t::aes_key_unwrap(kek_128, 17, wrapped, 24, error_buffer, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with invalid KEK length";
    
    // Invalid wrapped length (not multiple of 8)
    result = em_crypto_t::aes_key_unwrap(kek_128, 16, wrapped, 23, error_buffer, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with wrapped length not multiple of 8";
    
    // Wrapped data too short
    result = em_crypto_t::aes_key_unwrap(kek_128, 16, wrapped, 16, error_buffer, &error_len);
    EXPECT_EQ(result, 0) << "Should fail with wrapped length < 24";
}

TEST_F(EmCryptoTests, KDFHashLength)
{
    // Test basic KDF functionality with known inputs
    uint8_t key[32];
    for (int i = 0; i < 32; i++) {
        key[i] = static_cast<uint8_t>(i);
    }
    
    const char* label = "TestLabel";
    uint8_t context[16];
    for (int i = 0; i < 16; i++) {
        context[i] = static_cast<uint8_t>(0xFF - i);
    }
    
    uint8_t output[64];
    
    // Test successful KDF with SHA-256
    bool result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, output, 64);
    EXPECT_TRUE(result) << "KDF should succeed with valid inputs";
    
    // Verify output is not all zeros (sanity check)
    bool all_zeros = true;
    for (int i = 0; i < 64; i++) {
        if (output[i] != 0) {
            all_zeros = false;
            break;
        }
    }
    EXPECT_FALSE(all_zeros) << "KDF output should not be all zeros";
    
    // Test deterministic behavior (same inputs produce same outputs)
    uint8_t output2[64];
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, output2, 64);
    EXPECT_TRUE(result) << "Second KDF call should succeed";
    EXPECT_EQ(memcmp(output, output2, 64), 0) << "KDF should be deterministic";
    
    // Test with different output lengths
    // Note: The KDF includes the output length in the HMAC computation, so different 
    // output lengths will produce completely different results, not truncated versions
    uint8_t short_output[16];
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, short_output, 16);
    EXPECT_TRUE(result) << "KDF should work with shorter output";
    // Different lengths produce different outputs due to length being included in HMAC
    
    uint8_t long_output[128];
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, long_output, 128);
    EXPECT_TRUE(result) << "KDF should work with longer output";
    // Different lengths produce different outputs due to length being included in HMAC
    
    // Test with NULL context
    uint8_t output_no_context[32];
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 0, output_no_context, 32);
    EXPECT_TRUE(result) << "KDF should work with NULL context";

    // NULL context with a positive length must be rejected before it reaches HMAC, and must not touch the output
    uint8_t output_null_ctx[32];
    memset(output_null_ctx, 0xAA, sizeof(output_null_ctx));
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 1, output_null_ctx, 32);
    EXPECT_FALSE(result) << "Should fail with NULL context and positive context length";
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, nullptr, 16, output_null_ctx, 32);
    EXPECT_FALSE(result) << "Should fail with NULL context and context length 16";
    for (size_t i = 0; i < sizeof(output_null_ctx); i++) {
        EXPECT_EQ(output_null_ctx[i], 0xAA) << "Output must be untouched when the input is rejected";
    }
    
    // Test with different hash algorithms
    uint8_t sha1_output[32];
    result = em_crypto_t::kdf_hash_length(EVP_sha1(), key, 32, label, context, 16, sha1_output, 32);
    EXPECT_TRUE(result) << "KDF should work with SHA-1";
    EXPECT_NE(memcmp(output, sha1_output, 32), 0) << "Different hash algorithms should produce different outputs";
    
    // Test error conditions
    result = em_crypto_t::kdf_hash_length(nullptr, key, 32, label, context, 16, output, 32);
    EXPECT_FALSE(result) << "Should fail with NULL hash algorithm";
    
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), nullptr, 32, label, context, 16, output, 32);
    EXPECT_FALSE(result) << "Should fail with NULL key";
    
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 0, label, context, 16, output, 32);
    EXPECT_FALSE(result) << "Should fail with zero key length";
    
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, nullptr, context, 16, output, 32);
    EXPECT_FALSE(result) << "Should fail with NULL label";
    
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, nullptr, 32);
    EXPECT_FALSE(result) << "Should fail with NULL output";
    
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, output, 0);
    EXPECT_FALSE(result) << "Should fail with zero output length";
    
    // Test with very large output length (should fail due to counter limit)
    // With SHA-256 (32 bytes), we need more than 65535 * 32 = 2,097,120 bytes to exceed UINT16_MAX iterations
    size_t huge_len = 2100000;  // This requires 65625 iterations, exceeding UINT16_MAX
    uint8_t* large_output = new uint8_t[huge_len];
    result = em_crypto_t::kdf_hash_length(EVP_sha256(), key, 32, label, context, 16, large_output, huge_len);
    EXPECT_FALSE(result) << "Should fail with output length requiring > UINT16_MAX iterations";
    delete[] large_output;
}

TEST_F(EmCryptoTests, BundleECKey)
{
    // Create a test EC group (P-256)
    scoped_ec_group group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    ASSERT_NE(group.get(), nullptr) << "Failed to create EC group";
    
    // Generate a test key to get valid public/private key components
    scoped_ssl_key test_key(em_crypto_t::generate_ec_key(NID_X9_62_prime256v1));
    ASSERT_NE(test_key.get(), nullptr) << "Failed to generate test key";
    
    // Extract components from the test key
    scoped_bn priv_bn(em_crypto_t::get_priv_key_bn(test_key.get()));
    ASSERT_NE(priv_bn.get(), nullptr) << "Failed to get private key BN";
    
    scoped_ec_point pub_point(em_crypto_t::get_pub_key_point(test_key.get(), group.get()));
    ASSERT_NE(pub_point.get(), nullptr) << "Failed to get public key point";
    
    // Test bundling with both public and private key
    scoped_ssl_key bundled_full(em_crypto_t::bundle_ec_key(group.get(), pub_point.get(), priv_bn.get()));
    ASSERT_NE(bundled_full.get(), nullptr) << "Failed to bundle EC key with private key";
    
    // Verify the bundled key has the same components
    scoped_bn bundled_priv(em_crypto_t::get_priv_key_bn(bundled_full.get()));
    ASSERT_NE(bundled_priv.get(), nullptr) << "Failed to get private key from bundled key";
    
    scoped_ec_point bundled_pub(em_crypto_t::get_pub_key_point(bundled_full.get(), group.get()));
    ASSERT_NE(bundled_pub.get(), nullptr) << "Failed to get public key from bundled key";
    
    // Compare private keys
    EXPECT_EQ(BN_cmp(priv_bn.get(), bundled_priv.get()), 0) << "Private keys should match";
    
    // Compare public keys
    EXPECT_EQ(EC_POINT_cmp(group.get(), pub_point.get(), bundled_pub.get(), nullptr), 0) 
        << "Public keys should match";
    
    // Test bundling with only public key (no private key)
    scoped_ssl_key bundled_pub_only(em_crypto_t::bundle_ec_key(group.get(), pub_point.get(), nullptr));
    ASSERT_NE(bundled_pub_only.get(), nullptr) << "Failed to bundle EC key without private key";
    
    // Verify it has the public key
    scoped_ec_point bundled_pub_only_point(em_crypto_t::get_pub_key_point(bundled_pub_only.get(), group.get()));
    ASSERT_NE(bundled_pub_only_point.get(), nullptr) << "Failed to get public key from public-only bundled key";
    
    EXPECT_EQ(EC_POINT_cmp(group.get(), pub_point.get(), bundled_pub_only_point.get(), nullptr), 0) 
        << "Public keys should match in public-only bundle";
    
    // Verify it doesn't have a private key (should return NULL)
    scoped_bn bundled_pub_only_priv(em_crypto_t::get_priv_key_bn(bundled_pub_only.get()));
    EXPECT_EQ(bundled_pub_only_priv.get(), nullptr) << "Public-only bundle should not have private key";
    
    // Test with different curve (secp384r1)
    scoped_ec_group group384(EC_GROUP_new_by_curve_name(NID_secp384r1));
    ASSERT_NE(group384.get(), nullptr) << "Failed to create secp384r1 group";
    
    scoped_ssl_key test_key384(em_crypto_t::generate_ec_key(NID_secp384r1));
    ASSERT_NE(test_key384.get(), nullptr) << "Failed to generate secp384r1 test key";
    
    scoped_bn priv_bn384(em_crypto_t::get_priv_key_bn(test_key384.get()));
    ASSERT_NE(priv_bn384.get(), nullptr) << "Failed to get secp384r1 private key BN";
    
    scoped_ec_point pub_point384(em_crypto_t::get_pub_key_point(test_key384.get(), group384.get()));
    ASSERT_NE(pub_point384.get(), nullptr) << "Failed to get secp384r1 public key point";
    
    scoped_ssl_key bundled384(em_crypto_t::bundle_ec_key(group384.get(), pub_point384.get(), priv_bn384.get()));
    ASSERT_NE(bundled384.get(), nullptr) << "Failed to bundle secp384r1 EC key";
    
    // Verify the curve of the bundled key
    scoped_ec_group bundled_group(em_crypto_t::get_key_group(bundled384.get()));
    ASSERT_NE(bundled_group.get(), nullptr) << "Failed to get group from bundled secp384r1 key";
    
    int bundled_nid = EC_GROUP_get_curve_name(bundled_group.get());
    EXPECT_EQ(bundled_nid, NID_secp384r1) << "Bundled key should have correct curve";
    
    // Test error conditions
    SSL_KEY* null_result = em_crypto_t::bundle_ec_key(nullptr, pub_point.get(), priv_bn.get());
    EXPECT_EQ(null_result, nullptr) << "Should fail with NULL group";
    
    null_result = em_crypto_t::bundle_ec_key(group.get(), nullptr, priv_bn.get());
    EXPECT_EQ(null_result, nullptr) << "Should fail with NULL public key";
}

TEST_F(EmCryptoTests, PlatformHmacHashRFC4231TestCase1) {
    // RFC 4231 Test Case 1 (https://datatracker.ietf.org/doc/html/rfc4231#section-4.2)
    // Key = 0x0b repeated 20 times
    uint8_t key[20];
    memset(key, 0x0b, 20);
    
    // Data = "Hi There"
    char data[] = "Hi There";
    uint8_t hmac_result[32]; // SHA-256 output size
    
    uint8_t* addr[1] = { reinterpret_cast<uint8_t*>(data) };
    size_t len[1] = { strlen(data) };
    
    // Expected result from RFC 4231
    uint8_t expected[32] = {
        0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53,
        0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b, 0xf1, 0x2b,
        0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7,
        0x26, 0xe9, 0x37, 0x6c, 0x2e, 0x32, 0xcf, 0xf7
    };
    
    uint8_t result = em_crypto_t::platform_hmac_hash(
        EVP_sha256(),
        key, 20,
        1, addr, len,
        hmac_result
    );
    
    EXPECT_EQ(result, 1) << "HMAC calculation should succeed";
    EXPECT_EQ(memcmp(hmac_result, expected, 32), 0) << "HMAC result should match RFC 4231 test vector";
}

TEST_F(EmCryptoTests, PlatformHmacHashRFC4231TestCase2) {
    // RFC 4231 Test Case 2 (https://datatracker.ietf.org/doc/html/rfc4231#section-4.3)
    // Key = "Jefe"
    char key[] = "Jefe";
    
    // Data has two elements:
    // Element 1: "what do ya want " 
    // Element 2: "for nothing?"
    char data1[] = "what do ya want ";
    char data2[] = "for nothing?";
    uint8_t hmac_result[32];
    
    uint8_t* addr[2] = { reinterpret_cast<uint8_t*>(data1), reinterpret_cast<uint8_t*>(data2) };
    size_t len[2] = { strlen(data1), strlen(data2) };
    
    // Expected result from RFC 4231
    uint8_t expected[32] = {
        0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e,
        0x6a, 0x04, 0x24, 0x26, 0x08, 0x95, 0x75, 0xc7,
        0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83,
        0x9d, 0xec, 0x58, 0xb9, 0x64, 0xec, 0x38, 0x43
    };
    
    uint8_t result = em_crypto_t::platform_hmac_hash(
        EVP_sha256(),
        reinterpret_cast<uint8_t*>(key), strlen(key),
        2, addr, len,  // Note: num_elem = 2
        hmac_result
    );
    
    EXPECT_EQ(result, 1) << "HMAC calculation should succeed";
    EXPECT_EQ(memcmp(hmac_result, expected, 32), 0) << "HMAC result should match RFC 4231 test case 2";
}
/* em_crypto_t::wps_key_derivation_function(): NULL-pointer guards and known-answer derivations.
 * Every buffer is an exact-size heap allocation so AddressSanitizer reports any read past the key / prefix / label
 * or any write past the result. Expected values are HMAC-SHA256 WPS KDF outputs (i || prefix || label || bits) computed
 * independently (key = 00 01 .. 1f). */
namespace {
const char kWpsLabel[] = "Wi-Fi Easy and Secure Key Derivation";

struct WpsKdfBuf {
    uint8_t *p;
    size_t n;
    WpsKdfBuf(const uint8_t *src, size_t len, uint8_t fill = 0) : p(static_cast<uint8_t *>(malloc(len ? len : 1))), n(len)
    {
        if (src) memcpy(p, src, len); else memset(p, fill, len);
    }
    ~WpsKdfBuf() { free(p); }
};

std::vector<uint8_t> WpsKdfHex(const char *hex)
{
    std::vector<uint8_t> v;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2) {
        char b[3] = { hex[i], hex[i + 1], 0 };
        v.push_back(static_cast<uint8_t>(strtoul(b, NULL, 16)));
    }
    return v;
}

std::vector<uint8_t> WpsKdfKey()
{
    std::vector<uint8_t> k(32);
    for (size_t i = 0; i < k.size(); i++) k[i] = static_cast<uint8_t>(i);
    return k;
}
} // namespace

TEST(EmCryptoWpsKdfTests, NullLabelReturnsZeroAndLeavesResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0xAA);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, NULL, res.p, 32), 0);
    for (size_t i = 0; i < res.n; i++) EXPECT_EQ(res.p[i], 0xAA) << i;
}

TEST(EmCryptoWpsKdfTests, NullResultWithLengthReturnsZero)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size());
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 1), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 32), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 80), 0);
}

TEST(EmCryptoWpsKdfTests, NullPrefixWithLengthReturnsZeroAndLeavesResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0xAA);
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 4, label, res.p, 32), 0);
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 1, label, res.p, 32), 0);
    for (size_t i = 0; i < res.n; i++) EXPECT_EQ(res.p[i], 0xAA) << i;
}

TEST(EmCryptoWpsKdfTests, NullResultWithZeroLengthSucceeds)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size());
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, NULL, 0), 1);
}

TEST(EmCryptoWpsKdfTests, ZeroLengthLeavesNonNullResultUntouched)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 1, 0xAA);
    char label[] = "x";
    EXPECT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label, res.p, 0), 1);
    EXPECT_EQ(res.p[0], 0xAA);
}

TEST(EmCryptoWpsKdfTests, NullPrefixWithZeroLengthMatchesKnownDerivation)
{
    std::vector<uint8_t> k = WpsKdfKey();
    WpsKdfBuf key(k.data(), k.size()), res(NULL, 32, 0);
    std::vector<char> label(kWpsLabel, kWpsLabel + sizeof(kWpsLabel));
    ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label.data(), res.p, 32), 1);
    std::vector<uint8_t> want = WpsKdfHex("0f1dce3853bfd8cae77ed35f524bb54f6417742ff142fd832bb8fddb36eb5893");
    EXPECT_EQ(memcmp(res.p, want.data(), want.size()), 0);
}

TEST(EmCryptoWpsKdfTests, KnownDerivationsForPartialAndMultipleBlocks)
{
    struct { uint32_t len; const char *hex; } cases[] = {
        { 1,  "b6" },
        { 48, "2c841c3397baade089ed2fa41d3b35487d3f162d206bf0211663fd05a6c312726cdfe3777ee5289822a6c5d8d5c8fdfc" },
        { 80, "9a11d831eac2fa168c4d8000827b0d1857e144d88765b3b8ab23fd1245c6d24f89394b7a2ae581c1a67d842d78fed083ab1761913c7b2d8fc2c85d87cd37231a4b0ead5f24dfee5e7ad6d3222e3abb29" },
    };
    std::vector<uint8_t> k = WpsKdfKey();
    std::vector<char> label(kWpsLabel, kWpsLabel + sizeof(kWpsLabel));
    for (const auto &c : cases) {
        WpsKdfBuf key(k.data(), k.size()), res(NULL, c.len, 0);
        ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, NULL, 0, label.data(), res.p, c.len), 1) << c.len;
        std::vector<uint8_t> want = WpsKdfHex(c.hex);
        ASSERT_EQ(want.size(), c.len);
        EXPECT_EQ(memcmp(res.p, want.data(), c.len), 0) << c.len;
    }
}

TEST(EmCryptoWpsKdfTests, KnownDerivationWithLabelPrefix)
{
    std::vector<uint8_t> k = WpsKdfKey();
    const uint8_t pre[4] = { 1, 2, 3, 4 };
    WpsKdfBuf key(k.data(), k.size()), prefix(pre, sizeof(pre)), res(NULL, 40, 0);
    char label[] = "lbl";
    ASSERT_EQ(em_crypto_t::wps_key_derivation_function(key.p, prefix.p, prefix.n, label, res.p, 40), 1);
    std::vector<uint8_t> want = WpsKdfHex("25499023f5f9e5c3eb083aec1e890f44232cf1816b06870f039d32b24437a104b1bf87cd6a22029a");
    EXPECT_EQ(memcmp(res.p, want.data(), want.size()), 0);
}
