#include "plna/sandbox/seccomp.hpp"

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/socket.h>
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

static_assert(AF_INET == 2, "AF_INET must be 2");
static_assert(AF_INET6 == 10, "AF_INET6 must be 10");
static_assert(AF_NETLINK == 16, "AF_NETLINK must be 16");
static_assert(AF_PACKET == 17, "AF_PACKET must be 17");
// Classic BPF loads 32-bit words. args[0] is a u64; on little-endian
// x86_64 / aarch64 the domain sits in the low word at this offset.
static_assert(offsetof(seccomp_data, args[0]) == 16,
              "seccomp_data ABI: args[0] low word must be at offset 16");

sock_filter Stmt(std::uint16_t code, std::uint32_t k) {
  return sock_filter{code, 0, 0, k};
}

sock_filter Jump(std::uint16_t code, std::uint32_t k, std::uint8_t jt,
                 std::uint8_t jf) {
  return sock_filter{code, jt, jf, k};
}

// Precondition: none. Reloads the syscall number, then:
//   match `nr` -> kill if args[0] is a non-Unix network family apps must
//                 not own (INET/INET6/NETLINK/PACKET); otherwise ALLOW
//                 (AF_UNIX for ipcd); no match -> fall through.
//
// Block skipped by jf when the syscall number does not match (jf counts
// instructions after the jump). Size is derived so the offset cannot drift.
void AppendKillIpDomain(std::vector<sock_filter>& f, std::uint32_t nr) {
  const std::uint32_t arg0 =
      static_cast<std::uint32_t>(offsetof(seccomp_data, args[0]));
  const sock_filter block[] = {
      Stmt(BPF_LD | BPF_W | BPF_ABS, arg0),
      Jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(AF_INET), 0, 1),
      Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      Jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(AF_INET6), 0, 1),
      Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      Jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(AF_NETLINK), 0,
           1),
      Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      Jump(BPF_JMP | BPF_JEQ | BPF_K, static_cast<std::uint32_t>(AF_PACKET), 0,
           1),
      Stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      Stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  constexpr auto kSkip = static_cast<std::uint8_t>(
      sizeof(block) / sizeof(block[0]));
  static_assert(sizeof(block) / sizeof(block[0]) <= 255);

  f.push_back(Stmt(BPF_LD | BPF_W | BPF_ABS, offsetof(seccomp_data, nr)));
  f.push_back(Jump(BPF_JMP | BPF_JEQ | BPF_K, nr, /*jt=*/0, /*jf=*/kSkip));
  for (const sock_filter& insn : block) f.push_back(insn);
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

  // Hard denylist plus argument filters. Syscalls in `deny` are killed.
  // socket/socketpair: kill AF_INET/INET6/NETLINK/PACKET; allow AF_UNIX
  // (ipcd). Trailing ALLOW remains until device images ship a full allowlist.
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
#ifdef __NR_quotactl
      __NR_quotactl,
#endif
#ifdef __NR_nfsservctl
      __NR_nfsservctl,
#endif
#ifdef __NR_setdomainname
      __NR_setdomainname,
#endif
#ifdef __NR_sethostname
      __NR_sethostname,
#endif
#ifdef __NR_clock_settime
      __NR_clock_settime,
#endif
#ifdef __NR_clock_settime64
      __NR_clock_settime64,
#endif
#ifdef __NR_settimeofday
      __NR_settimeofday,
#endif
#ifdef __NR_stime
      __NR_stime,
#endif
#ifdef __NR_adjtimex
      __NR_adjtimex,
#endif
#ifdef __NR_clock_adjtime
      __NR_clock_adjtime,
#endif
#ifdef __NR_vhangup
      __NR_vhangup,
#endif
#ifdef __NR_lookup_dcookie
      __NR_lookup_dcookie,
#endif
#ifdef __NR_modify_ldt
      __NR_modify_ldt,
#endif
#ifdef __NR_kcmp
      __NR_kcmp,
#endif
#ifdef __NR_chroot
      __NR_chroot,
#endif
#ifdef __NR_fanotify_init
      __NR_fanotify_init,
#endif
#ifdef __NR_fanotify_mark
      __NR_fanotify_mark,
#endif
#ifdef __NR_create_module
      __NR_create_module,
#endif
#ifdef __NR_query_module
      __NR_query_module,
#endif
#ifdef __NR_uselib
      __NR_uselib,
#endif
      // New mount API would otherwise bypass the __NR_mount deny.
#ifdef __NR_fsopen
      __NR_fsopen,
#endif
#ifdef __NR_fsconfig
      __NR_fsconfig,
#endif
#ifdef __NR_fsmount
      __NR_fsmount,
#endif
#ifdef __NR_fspick
      __NR_fspick,
#endif
#ifdef __NR_open_tree
      __NR_open_tree,
#endif
#ifdef __NR_move_mount
      __NR_move_mount,
#endif
#ifdef __NR_mount_setattr
      __NR_mount_setattr,
#endif
#ifdef __NR_io_uring_setup
      __NR_io_uring_setup,
#endif
#ifdef __NR_io_uring_enter
      __NR_io_uring_enter,
#endif
#ifdef __NR_io_uring_register
      __NR_io_uring_register,
#endif
#ifdef __NR_memfd_secret
      __NR_memfd_secret,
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

  AppendKillIpDomain(f, static_cast<std::uint32_t>(__NR_socket));
#ifdef __NR_socketpair
  AppendKillIpDomain(f, static_cast<std::uint32_t>(__NR_socketpair));
#endif
  f.push_back(Stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

  return InstallFilter(f, error);
}

}  // namespace plna::sandbox
