// Interactive client: sends each line of stdin to the example server.
// Usage: example_client [host]

#include "common.hpp"
#include <iostream>

int main(int argc, char **argv) {
  std::string host = argc > 1 ? argv[1] : "localhost";
  try {
    ionet::Client<ChatSession> client(host, chat_port);
    std::cout << "Connected to " << host << " (encrypted, compressed). "
              << "Type messages, Ctrl+D to quit.\n";

    std::string line;
    while (std::getline(std::cin, line)) {
      if (line.empty()) {
        continue;
      }
      uint64_t reply = 0;
      if (!client.send(ChatMessage{"client", line}) || !client.recv(reply)) {
        std::cerr << "Connection lost: " << ionet::to_string(client.error())
                  << "\n";
        return 1;
      }
      std::cout << "Server got " << reply << " bytes\n";
    }
  } catch (const std::exception &e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}
