#include "plna/sandbox/seccomp.hpp"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

namespace plna::sandbox {
namespace {

#if defined(__x86_64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
constexpr std::uint32_t kArch = AUDIT_ARCH_AARCH64;
#else
#error "unsupported arch for PLNA seccomp"
#endif

sock_filter Stmt(std::uint16_t code, std::uint32_t k) {
  return sock_filter{code, 0, 0, k};
}

sock_filter Jump(std::uint16_t code, std::uint32_t k, std::uint8_t jt,
                 std::uint8_t jf) {
  return sock_filter{code, jt, jf, k};
}

bool InstallFilter(std::vector<sock_filter>& prog, std::string& error) {
  if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    error = std::string("PR_SET_NO_NEW_PRIVS: ") + std::strerror(errno);
    return false;
  }
  sock_fprog fp{};
  fp.len = static_cast<unsigned short>(prog.size());
  fp.filter = prog.data();
  if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fp) != 0) {
    error = std::string("PR_SET_SECCOMP: ") + std::strerror(errno);
    return false;
  }
  return true;
}

}  // namespace

bool ApplySeccompProfile(std::string_view profile, std::string& error) {
  if (profile != "PLNA_STRICT" && profile != "strict") {
    error = "unknown seccomp profile";
    return false;
  }

  // Host-scaffold profile: default-allow with hard deny of privilege/escape
  // syscalls. Device images can later switch to a tight allowlist.
  const int deny[] = {
      __NR_ptrace,
      __NR_mount,
#ifdef __NR_umount2
      __NR_umount2,
#endif
#ifdef __NR_umount
      __NR_umount,
#endif
      __NR_reboot,
      __NR_swapon,
      __NR_swapoff,
      __NR_init_module,
      __NR_delete_module,
#ifdef __NR_finit_module
      __NR_finit_module,
#endif
#ifdef __NR_kexec_load
      __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
      __NR_kexec_file_load,
#endif
#ifdef __NR_bpf
      __NR_bpf,
#endif
#ifdef __NR_perf_event_open
      __NR_perf_event_open,
#endif
#ifdef __NR_process_vm_readv
      __NR_process_vm_readv,
#endif
#ifdef __NR_process_vm_writev
      __NR_process_vm_writev,
#endif
#ifdef __NR_pivot_root
      __NR_pivot_root,
#endif
#ifdef __NR_userfaultfd
      __NR_userfaultfd,
#endif
#ifdef __NR_open_by_handle_at
      __NR_open_by_handle_at,
#endif
#ifdef __NR_setns
      __NR_setns,
#endif
#ifdef __NR_unshare
      __NR_unshare,
#endif
#ifdef __NR_keyctl
      __NR_keyctl,
#endif
#ifdef __NR_add_key
      __NR_add_key,
#endif
#ifdef __NR_request_key
      __NR_request_key,
#endif
#ifdef __NR_syslog
      __NR_syslog,
#endif
#ifdef __NR_acct
      __NR_acct,
#endif
#ifdef __NR_ioperm
      __NR_ioperm,
#endif
#ifdef __NR_iopl
      __NR_iopl,
#endif
  };

  std::vector<sock_filter> f;
  f.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, arch)));
  f.push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, kArch, 1, 0));
  f.push_back(Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
  f.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));

  for (int nr : deny) {
    f.push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(nr),
                     0, 1));
    f.push_back(Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));
  }
  f.push_back(Stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

  return InstallFilter(f, error);
}

}  // namespace plna::sandbox
