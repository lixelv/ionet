#include "ionet/ionet.hpp"
#include "test.hpp"

size_t link_a_packed_size();

TEST(TwoTranslationUnitsLink) {
  auto data = ionet::serialize(std::string("aaaa"));
  CHECK(link_a_packed_size() == ionet::huffman::compress(data).size() +
                                    ionet::lz4::compress(data).size() +
                                    ionet::deflate::compress(data).size());
  CHECK(std::string(IONET_VERSION) == "2.1.0");
}

TEST_MAIN()
