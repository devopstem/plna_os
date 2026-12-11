#pragma once

#include <cstring>
#include <string>
#include <strings.h>

namespace plna::shell {

inline void Scrub(std::string* s) {
  if (!s || s->empty())
    return;
  explicit_bzero(s->data(), s->size());
  s->clear();
}

inline bool Hit(double x, double y, double bx, double by, double w, double h) {
  return x >= bx && x <= bx + w && y >= by && y <= by + h;
}

}  // namespace plna::shell
