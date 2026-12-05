#pragma once

#include <cstdint>
#include <string>

namespace plna::shell {

// US-QWERTY linux evdev scancodes → text (no xkbcommon in tree).
inline bool AppendUsQwerty(std::string* field, uint32_t linux_code, bool shift,
                           size_t max_len) {
  if (!field || field->size() >= max_len) return false;
  char ch = 0;
  if (linux_code >= 2 && linux_code <= 10) {
    const char* dig = shift ? "!@#$%^&*(" : "123456789";
    ch = dig[linux_code - 2];
  } else if (linux_code == 11) {
    ch = shift ? ')' : '0';
  } else if (linux_code >= 16 && linux_code <= 25) {
    const char* row = "qwertyuiop";
    ch = row[linux_code - 16];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 30 && linux_code <= 38) {
    const char* row = "asdfghjkl";
    ch = row[linux_code - 30];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
  } else if (linux_code >= 44 && linux_code <= 50) {
    const char* row = "zxcvbnm";
    ch = row[linux_code - 44];
    if (shift) ch = static_cast<char>(ch - 'a' + 'A');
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
  if (!ch) return false;
  *field += ch;
  return true;
}

}  // namespace plna::shell
