// Echo server: replies to every message with its length. Ctrl+C to quit.

#include "common.hpp"
#include <csignal>
#include <iostream>
#include <thread>

int main() {
  // Block SIGINT/SIGTERM in every thread and wait for them in one thread:
  // Server::stop() takes a lock, so it must not run inside a signal handler.
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGINT);
  sigaddset(&signals, SIGTERM);
  pthread_sigmask(SIG_BLOCK, &signals, nullptr);

  try {
    ionet::Server<ChatSession> server(chat_port);
    std::thread waiter([&] {
      int sig = 0;
      sigwait(&signals, &sig);
      server.stop();
    });
    std::cout << "Listening on port " << server.port()
              << " (Encrypted<Compressed<Plain>>)\n";

    server.listen_loop([](ChatSession &session) {
      ChatMessage msg;
      while (session.recv(msg)) {
        std::cout << "[" << msg.author << "] " << msg.text << "\n";
        if (!session.send(uint64_t(msg.text.size()))) {
          break;
        }
      }
      if (session.error() != ionet::Error::Closed) {
        std::cerr << "client dropped: " << ionet::to_string(session.error())
                  << "\n";
      }
    });
    waiter.join();
    std::cout << "Server stopped\n";
  } catch (const std::exception &e) {
    std::cerr << "Error: " << e.what() << "\n";
    return 1;
  }
}
