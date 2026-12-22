#include <gtest/gtest.h>

#include <optional>
#include <string>
#include <vector>

import openproof.provider.enterprise.presentation;
import openproof.authentication.web3.presentation;

TEST(EnterprisePresentationClaimTest, AllowsSpacesAndUtf8WithinProfileLimit)
{
    using openproof::provider::enterprise::presentation::safePresentationText;

    const std::string utf8Name = std::string{"Jos"} + "\xC3\xA9" + " Alvarez";
    EXPECT_TRUE(safePresentationText("Ada Lovelace"));
    EXPECT_TRUE(safePresentationText(utf8Name));
    EXPECT_TRUE(safePresentationText(std::string(256U, 'a')));
}

TEST(EnterprisePresentationClaimTest, RejectsControlCharactersAndOversizedValues)
{
    using openproof::provider::enterprise::presentation::safePresentationText;

    EXPECT_FALSE(safePresentationText("Ada\nLovelace"));
    EXPECT_FALSE(safePresentationText(std::string(257U, 'a')));
    EXPECT_FALSE(safePresentationText(""));
}

TEST(EnterpriseSamlValidationTest, RequiresEveryAudienceRestrictionToPermitServiceProvider)
{
    using openproof::provider::enterprise::presentation::samlAudienceRestrictionsPermit;

    const std::string expected{"https://sp.example.test/metadata"};
    EXPECT_TRUE(samlAudienceRestrictionsPermit(
        {{"https://other.example.test", expected},
         {expected, "https://partner.example.test"}},
        expected));
    EXPECT_FALSE(samlAudienceRestrictionsPermit(
        {{expected}, {"https://other.example.test"}},
        expected));
    EXPECT_FALSE(samlAudienceRestrictionsPermit(
        {{expected}, {}},
        expected));
    EXPECT_FALSE(samlAudienceRestrictionsPermit({}, expected));
}

TEST(EnterpriseSamlValidationTest, ValidatesEntityIssuerIdentityAndFormat)
{
    using openproof::provider::enterprise::presentation::validSamlEntityIssuer;

    const std::string expected{"https://idp.example.test/entity"};
    EXPECT_TRUE(validSamlEntityIssuer(expected, std::nullopt, expected));
    EXPECT_TRUE(validSamlEntityIssuer(
        expected,
        std::optional<std::string>{
            "urn:oasis:names:tc:SAML:2.0:nameid-format:entity"},
        expected));
    EXPECT_FALSE(validSamlEntityIssuer(
        "https://other.example.test/entity", std::nullopt, expected));
    EXPECT_FALSE(validSamlEntityIssuer(
        expected,
        std::optional<std::string>{
            "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"},
        expected));
}

TEST(Web3PresentationMetadataTest, DiscardsUnsafeTextWithoutBlockingAuthentication)
{
    using openproof::authentication::web3::presentation::presentationText;

    EXPECT_EQ(presentationText(std::optional<std::string>{"Ada Lovelace"}, 256U),
              std::optional<std::string>{"Ada Lovelace"});
    EXPECT_FALSE(presentationText(std::optional<std::string>{"Ada\nLovelace"}, 256U));
    EXPECT_FALSE(presentationText(std::optional<std::string>{"Ada\x7fLovelace"}, 256U));
    EXPECT_FALSE(presentationText(std::optional<std::string>{}, 256U));
}

TEST(Web3PresentationMetadataTest, KeepsOnlyStructurallyValidHttpsPictureUrls)
{
    using openproof::authentication::web3::presentation::presentationPictureUrl;

    const auto valid = presentationPictureUrl(std::optional<std::string>{
        "https://imagedelivery.example.test:443/avatar/42?variant=large"});
    ASSERT_TRUE(valid);
    EXPECT_EQ(*valid,
              "https://imagedelivery.example.test:443/avatar/42?variant=large");

    for (const std::string value : {
             "http://images.example.test/avatar.png",
             "https:///avatar.png",
             "https://user@images.example.test/avatar.png",
             "https://images.example.test:0/avatar.png",
             "https://images.example.test:70000/avatar.png",
             "https://images.example.test:/avatar.png",
             "https://images.example.test/avatar.png#fragment",
             "https://images.example.test\\avatar.png",
             "https://images.example.test/avatar image.png"}) {
        EXPECT_FALSE(presentationPictureUrl(std::optional<std::string>{value})) << value;
    }
}
