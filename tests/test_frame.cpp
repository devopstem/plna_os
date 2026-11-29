#include <cassert>
#include <iostream>
#include <string>

#include <sys/socket.h>
#include <unistd.h>

#include "plna/ipc/frame.hpp"

int main() {
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  const std::string payload = R"({"hello":"plna"})";
  assert(plna::ipc::WriteFrame(sv[0], payload));
  std::string got;
  assert(plna::ipc::ReadFrame(sv[1], got));
  assert(got == payload);
  close(sv[0]);
  close(sv[1]);
  std::cout << "test_frame OK\n";
  return 0;
}
