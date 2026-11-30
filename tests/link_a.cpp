// Second translation unit including every header: v1 failed to link here
// because socket.hpp defined non-inline functions.
#include "ionet/ionet.hpp"

size_t link_a_packed_size() {
  return ionet::huffman::compress(ionet::serialize(std::string("aaaa"))).size();
}
