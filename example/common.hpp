#pragma once

#include <ionet/ionet.hpp>

// Both sides must use the same stack: data is compressed, then encrypted.
using ChatSession =
    ionet::EncryptedSession<ionet::CompressedSession<ionet::PlainSession>>;

inline constexpr uint16_t chat_port = 8002;

struct ChatMessage {
  std::string author;
  std::string text;
  SERIALIZABLE(author, text)
};
