// Optional TPM2 path (tpm2-tss). Built only when PLNA_HAVE_TPM2_TSS=1.
#if defined(PLNA_HAVE_TPM2_TSS)

#include "plna/harden/tpm_hw.hpp"

#include <cstring>
#include <filesystem>
#include <fstream>
#include <tss2/tss2_esys.h>
#include <tss2/tss2_rc.h>

namespace fs = std::filesystem;

namespace plna::harden {
namespace {

constexpr char kHwMagic[] = "PLNATPM2";
// Owner-defined NV index for sealed blobs (scaffold; PCR policy later).
constexpr TPM2_HANDLE kNvBase = 0x01500020;

TPM2_HANDLE NvHandleForName(const std::string& name) {
  // Stable small hash into a reserved index band.
  std::uint32_t h = 0x811c9dc5u;
  for (unsigned char c : name) {
    h ^= c;
    h *= 0x01000193u;
  }
  return kNvBase + (h & 0x0Fu);
}

fs::path MarkerPath(const std::string& root, const std::string& name) {
  return fs::path(root) / "security" / "attest" / (name + ".seal");
}

}  // namespace

bool TpmHwAvailable() {
  if (!fs::exists("/dev/tpmrm0") && !fs::exists("/dev/tpm0"))
    return false;
  ESYS_CONTEXT* ctx = nullptr;
  const TSS2_RC rc = Esys_Initialize(&ctx, nullptr, nullptr);
  if (rc != TSS2_RC_SUCCESS)
    return false;
  Esys_Finalize(&ctx);
  return true;
}

bool TpmHwSeal(const std::string& root,
               const std::string& name,
               const std::vector<std::uint8_t>& plaintext,
               std::string& error) {
  if (plaintext.empty() || plaintext.size() > 128) {
    error = "HW seal size";
    return false;
  }
  ESYS_CONTEXT* ctx = nullptr;
  TSS2_RC rc = Esys_Initialize(&ctx, nullptr, nullptr);
  if (rc != TSS2_RC_SUCCESS) {
    error = "Esys_Initialize failed";
    return false;
  }

  const TPM2_HANDLE nv_raw = NvHandleForName(name);
  ESYS_TR nv = ESYS_TR_NONE;
  bool ok = false;
  do {
    // Best-effort undefine old index.
    if (Esys_TR_FromTPMPublic(ctx, nv_raw, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &nv) ==
        TSS2_RC_SUCCESS) {
      (void)Esys_NV_UndefineSpace(
          ctx, ESYS_TR_RH_OWNER, nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE);
      Esys_FlushContext(ctx, nv);
      nv = ESYS_TR_NONE;
    }

    TPM2B_NV_PUBLIC pub = {};
    pub.nvPublic.nvIndex = nv_raw;
    pub.nvPublic.nameAlg = TPM2_ALG_SHA256;
    pub.nvPublic.attributes = TPMA_NV_OWNERWRITE | TPMA_NV_OWNERREAD | TPMA_NV_AUTHWRITE |
                              TPMA_NV_AUTHREAD | TPMA_NV_WRITEDEFINE;
    pub.nvPublic.dataSize = static_cast<UINT16>(plaintext.size());
    pub.size = sizeof(pub.nvPublic);

    TPM2B_AUTH auth = {};
    rc = Esys_NV_DefineSpace(
        ctx, ESYS_TR_RH_OWNER, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &auth, &pub, &nv);
    if (rc != TSS2_RC_SUCCESS) {
      error = "NV_DefineSpace failed";
      break;
    }

    TPM2B_MAX_NV_BUFFER buf = {};
    buf.size = static_cast<UINT16>(plaintext.size());
    std::memcpy(buf.buffer, plaintext.data(), plaintext.size());
    rc = Esys_NV_Write(ctx, nv, nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, &buf, 0);
    if (rc != TSS2_RC_SUCCESS) {
      error = "NV_Write failed";
      break;
    }

    const auto path = MarkerPath(root, name);
    fs::create_directories(path.parent_path());
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(kHwMagic, 8);
    const std::uint32_t idx = nv_raw;
    const std::uint32_t n = static_cast<std::uint32_t>(plaintext.size());
    out.write(reinterpret_cast<const char*>(&idx), 4);
    out.write(reinterpret_cast<const char*>(&n), 4);
    fs::permissions(
        path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);
    ok = static_cast<bool>(out);
  } while (false);

  if (nv != ESYS_TR_NONE)
    Esys_FlushContext(ctx, nv);
  Esys_Finalize(&ctx);
  return ok;
}

bool TpmHwUnseal(const std::string& root,
                 const std::string& name,
                 std::vector<std::uint8_t>& plaintext,
                 std::string& error) {
  const auto path = MarkerPath(root, name);
  if (!fs::exists(path)) {
    error = "seal not found";
    return false;
  }
  std::ifstream in(path, std::ios::binary);
  char magic[8] = {};
  in.read(magic, 8);
  if (std::string(magic, 8) != kHwMagic) {
    error = "not a HW seal";
    return false;
  }
  std::uint32_t idx = 0;
  std::uint32_t n = 0;
  in.read(reinterpret_cast<char*>(&idx), 4);
  in.read(reinterpret_cast<char*>(&n), 4);
  if (n == 0 || n > 128) {
    error = "corrupt HW seal marker";
    return false;
  }

  ESYS_CONTEXT* ctx = nullptr;
  TSS2_RC rc = Esys_Initialize(&ctx, nullptr, nullptr);
  if (rc != TSS2_RC_SUCCESS) {
    error = "Esys_Initialize failed";
    return false;
  }
  ESYS_TR nv = ESYS_TR_NONE;
  bool ok = false;
  do {
    rc = Esys_TR_FromTPMPublic(ctx, idx, ESYS_TR_NONE, ESYS_TR_NONE, ESYS_TR_NONE, &nv);
    if (rc != TSS2_RC_SUCCESS) {
      error = "NV public lookup failed";
      break;
    }
    TPM2B_MAX_NV_BUFFER* out = nullptr;
    rc = Esys_NV_Read(
        ctx, nv, nv, ESYS_TR_PASSWORD, ESYS_TR_NONE, ESYS_TR_NONE, static_cast<UINT16>(n), 0, &out);
    if (rc != TSS2_RC_SUCCESS || !out) {
      error = "NV_Read failed";
      Esys_Free(out);
      break;
    }
    plaintext.assign(out->buffer, out->buffer + out->size);
    Esys_Free(out);
    ok = true;
  } while (false);
  if (nv != ESYS_TR_NONE)
    Esys_FlushContext(ctx, nv);
  Esys_Finalize(&ctx);
  return ok;
}

}  // namespace plna::harden

#else  // !PLNA_HAVE_TPM2_TSS

#include "plna/harden/tpm_hw.hpp"

namespace plna::harden {

bool TpmHwAvailable() {
  return false;
}

bool TpmHwSeal(const std::string&,
               const std::string&,
               const std::vector<std::uint8_t>&,
               std::string& error) {
  error = "tpm2-tss not linked";
  return false;
}

bool TpmHwUnseal(const std::string&,
                 const std::string&,
                 std::vector<std::uint8_t>&,
                 std::string& error) {
  error = "tpm2-tss not linked";
  return false;
}

}  // namespace plna::harden

#endif
