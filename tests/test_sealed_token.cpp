#include <cassert>
#include <iostream>
#include <string>
#include <unistd.h>

#include "plna/ipc/sealed_token.hpp"

int main() {
  std::string err;
  const std::string token = "plna-test-token-payload";
  const int fd = plna::ipc::CreateSealedTokenMemfd(token, err);
  assert(fd >= 0);
  std::string out;
  assert(plna::ipc::ReadSealedTokenMemfd(fd, out, err));
  assert(out == token);
  assert(::write(fd, "x", 1) < 0);
  ::close(fd);
  std::cout << "test_sealed_token OK\n";
  return 0;
}
