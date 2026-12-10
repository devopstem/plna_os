#include "plna/ipc/sealed_token.hpp"

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

namespace plna::ipc {

int CreateSealedTokenMemfd(std::string_view token, std::string& error) {
  const int fd = ::memfd_create("plna-cap", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd < 0) {
    error = std::string("memfd_create: ") + std::strerror(errno);
    return -1;
  }
  if (::ftruncate(fd, static_cast<off_t>(token.size())) != 0) {
    error = std::string("ftruncate: ") + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  ssize_t off = 0;
  while (static_cast<size_t>(off) < token.size()) {
    const ssize_t n = ::write(fd, token.data() + off, token.size() - static_cast<size_t>(off));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      error = std::string("write: ") + std::strerror(errno);
      ::close(fd);
      return -1;
    }
    off += n;
  }
  // Seal: no more writes/shrink/grow; lock seals.
  const int seals = F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE;
  if (::fcntl(fd, F_ADD_SEALS, seals) != 0) {
    error = std::string("F_ADD_SEALS: ") + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  if (::lseek(fd, 0, SEEK_SET) < 0) {
    error = std::string("lseek: ") + std::strerror(errno);
    ::close(fd);
    return -1;
  }
  return fd;
}

bool ReadSealedTokenMemfd(int fd, std::string& out, std::string& error) {
  if (::lseek(fd, 0, SEEK_SET) < 0) {
    error = std::string("lseek: ") + std::strerror(errno);
    return false;
  }
  out.clear();
  char buf[4096];
  while (true) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR)
        continue;
      error = std::string("read: ") + std::strerror(errno);
      return false;
    }
    if (n == 0)
      break;
    out.append(buf, static_cast<size_t>(n));
  }
  return true;
}

}  // namespace plna::ipc
