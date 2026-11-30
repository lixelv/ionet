#include "ionet/ionet.hpp"
#include "test.hpp"

size_t link_a_packed_size();

TEST(TwoTranslationUnitsLink) {
  CHECK(link_a_packed_size() ==
        ionet::huffman::compress(ionet::serialize(std::string("aaaa"))).size());
  CHECK(std::string(IONET_VERSION) == "2.0.0");
}

TEST_MAIN()
