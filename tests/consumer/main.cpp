#include <ionet/ionet.hpp>
#include <cstdio>

int main() {
  ionet::Bytes b = ionet::serialize(std::string("installed"));
  std::printf("ionet %s, %zu bytes\n", IONET_VERSION, b.size());
  return b.size() == 13 ? 0 : 1;
}
