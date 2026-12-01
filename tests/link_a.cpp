// Second translation unit including every header: v1 failed to link here
// because socket.hpp defined non-inline functions.
#include "ionet/ionet.hpp"

size_t link_a_packed_size() {
  auto data = ionet::serialize(std::string("aaaa"));
  return ionet::huffman::compress(data).size() + ionet::lz4::compress(data).size() +
         ionet::deflate::compress(data).size();
}
