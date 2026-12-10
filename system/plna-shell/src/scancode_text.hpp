#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace plna::shell {

// Append UTF-8 (from xkb or OSK). ascii_only skips non-ASCII (owner passwords).
inline bool AppendUtf8Field(std::string* field,
                            std::string_view utf8,
                            size_t max_len,
                            bool ascii_only) {
  if (!field || utf8.empty() || field->size() >= max_len)
    return false;
  bool any = false;
  for (unsigned char c : utf8) {
    if (field->size() >= max_len)
      break;
    if (c < 32)
      continue;
    if (ascii_only && c > 126)
      continue;
    *field += static_cast<char>(c);
    any = true;
  }
  return any;
}

// US-QWERTY linux evdev scancodes → text (fallback when xkb unavailable).
// Letters: Shift XOR Caps. Digits/symbols: Shift only (Caps ignored).
inline bool AppendUsQwerty(
    std::string* field, uint32_t linux_code, bool shift, size_t max_len, bool caps = false) {
  if (!field || field->size() >= max_len)
    return false;
  char ch = 0;
  const bool letter_up = shift ^ caps;
  if (linux_code >= 2 && linux_code <= 10) {
    const char* dig = shift ? "!@#$%^&*(" : "123456789";
    ch = dig[linux_code - 2];
  } else if (linux_code == 11) {
    ch = shift ? ')' : '0';
  } else if (linux_code >= 16 && linux_code <= 25) {
    const char* row = "qwertyuiop";
    ch = row[linux_code - 16];
    if (letter_up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 30 && linux_code <= 38) {
    const char* row = "asdfghjkl";
    ch = row[linux_code - 30];
    if (letter_up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 44 && linux_code <= 50) {
    const char* row = "zxcvbnm";
    ch = row[linux_code - 44];
    if (letter_up)
      ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code == 12) {
    ch = shift ? '_' : '-';
  } else if (linux_code == 13) {
    ch = shift ? '+' : '=';
  } else if (linux_code == 26) {
    ch = shift ? '{' : '[';
  } else if (linux_code == 27) {
    ch = shift ? '}' : ']';
  } else if (linux_code == 39) {
    ch = shift ? ':' : ';';
  } else if (linux_code == 40) {
    ch = shift ? '"' : '\'';
  } else if (linux_code == 41) {
    ch = shift ? '~' : '`';
  } else if (linux_code == 43) {
    ch = shift ? '|' : '\\';
  } else if (linux_code == 51) {
    ch = shift ? '<' : ',';
  } else if (linux_code == 52) {
    ch = shift ? '>' : '.';
  } else if (linux_code == 53) {
    ch = shift ? '?' : '/';
  } else if (linux_code == 57) {
    ch = ' ';
  }
  if (!ch)
    return false;
  *field += ch;
  return true;
}

}  // namespace plna::shell
