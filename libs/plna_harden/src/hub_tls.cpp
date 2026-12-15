#include "plna/harden/hub_tls.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#include "plna/crypto/hash.hpp"

namespace plna::harden {
namespace {

constexpr const char* kDnsName = "plna-hub";

bool IsSymlink(const std::filesystem::path& p) {
  std::error_code ec;
  return std::filesystem::is_symlink(p, ec);
}

bool IsRegular(const std::filesystem::path& p) {
  std::error_code ec;
  return std::filesystem::is_regular_file(p, ec) && !IsSymlink(p);
}

bool WriteBytesNofollowExcl(const std::filesystem::path& path,
                            const unsigned char* data,
                            size_t n,
                            mode_t mode,
                            std::string* error) {
  if (path.empty()) {
    if (error)
      *error = "DENIED: hub tls path";
    return false;
  }
  const int fd = ::open(path.c_str(),
                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                        static_cast<mode_t>(mode));
  if (fd < 0) {
    if (error)
      *error = "DENIED: hub tls write";
    return false;
  }
  const ssize_t w = ::write(fd, data, n);
  if (::fchmod(fd, mode) != 0) {
    ::close(fd);
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (error)
      *error = "DENIED: hub tls mode";
    return false;
  }
  ::close(fd);
  if (w != static_cast<ssize_t>(n)) {
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (error)
      *error = "DENIED: hub tls short write";
    return false;
  }
  return true;
}

// Hub LAN Store leaf: P-256 ECDSA, CN=plna-hub, ~10y, PEM out.
// Fail closed on any OpenSSL error; caller persists with O_NOFOLLOW.
bool GenerateSelfSigned(std::string* crt_pem, std::string* key_pem, std::string* error) {
  EVP_PKEY* pkey = nullptr;
  EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
  if (!pctx) {
    if (error)
      *error = "DENIED: hub tls keygen";
    return false;
  }
  if (EVP_PKEY_keygen_init(pctx) != 1 ||
      EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) != 1 ||
      EVP_PKEY_keygen(pctx, &pkey) != 1 || !pkey) {
    EVP_PKEY_CTX_free(pctx);
    if (error)
      *error = "DENIED: hub tls keygen";
    return false;
  }
  EVP_PKEY_CTX_free(pctx);

  X509* cert = X509_new();
  if (!cert) {
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls cert";
    return false;
  }
  if (X509_set_version(cert, 2) != 1 || ASN1_INTEGER_set(X509_get_serialNumber(cert), 1) != 1) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls cert";
    return false;
  }
  X509_gmtime_adj(X509_get_notBefore(cert), 0);
  X509_gmtime_adj(X509_get_notAfter(cert), 60L * 60L * 24L * 3650L);  // ~10y
  if (X509_set_pubkey(cert, pkey) != 1) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls pubkey";
    return false;
  }
  X509_NAME* name = X509_get_subject_name(cert);
  if (!name ||
      X509_NAME_add_entry_by_txt(
          name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(kDnsName), -1, -1, 0) !=
          1 ||
      X509_set_issuer_name(cert, name) != 1) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls name";
    return false;
  }

  // subjectAltName DNS:plna-hub
  GENERAL_NAMES* sans = sk_GENERAL_NAME_new_null();
  GENERAL_NAME* gn = GENERAL_NAME_new();
  ASN1_IA5STRING* ia5 = ASN1_IA5STRING_new();
  if (!sans || !gn || !ia5 || !ASN1_STRING_set(ia5, kDnsName, -1)) {
    ASN1_IA5STRING_free(ia5);
    GENERAL_NAME_free(gn);
    sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls san";
    return false;
  }
  GENERAL_NAME_set0_value(gn, GEN_DNS, ia5);
  sk_GENERAL_NAME_push(sans, gn);
  if (X509_add1_ext_i2d(cert, NID_subject_alt_name, sans, 0, 0) <= 0) {
    sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls san";
    return false;
  }
  sk_GENERAL_NAME_pop_free(sans, GENERAL_NAME_free);

  if (X509_sign(cert, pkey, EVP_sha256()) == 0) {
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls sign";
    return false;
  }

  BIO* kbio = BIO_new(BIO_s_mem());
  BIO* cbio = BIO_new(BIO_s_mem());
  if (!kbio || !cbio ||
      PEM_write_bio_PrivateKey(kbio, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1 ||
      PEM_write_bio_X509(cbio, cert) != 1) {
    BIO_free(kbio);
    BIO_free(cbio);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls pem";
    return false;
  }
  char* kdata = nullptr;
  char* cdata = nullptr;
  const long klen = BIO_get_mem_data(kbio, &kdata);
  const long clen = BIO_get_mem_data(cbio, &cdata);
  if (klen <= 0 || clen <= 0 || !kdata || !cdata) {
    BIO_free(kbio);
    BIO_free(cbio);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    if (error)
      *error = "DENIED: hub tls pem";
    return false;
  }
  key_pem->assign(kdata, static_cast<size_t>(klen));
  crt_pem->assign(cdata, static_cast<size_t>(clen));
  BIO_free(kbio);
  BIO_free(cbio);
  X509_free(cert);
  EVP_PKEY_free(pkey);
  return true;
}

std::vector<uint8_t> CertDerFromPemFile(const std::filesystem::path& crt, std::string* error) {
  if (IsSymlink(crt) || !IsRegular(crt)) {
    if (error)
      *error = "DENIED: hub.crt";
    return {};
  }
  const int fd = ::open(crt.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    if (error)
      *error = "DENIED: hub.crt open";
    return {};
  }
  std::vector<unsigned char> pem(64 * 1024);
  const ssize_t n = ::read(fd, pem.data(), pem.size());
  ::close(fd);
  if (n <= 0 || n >= static_cast<ssize_t>(pem.size())) {
    if (error)
      *error = "DENIED: hub.crt read";
    return {};
  }
  BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(n));
  if (!bio) {
    if (error)
      *error = "DENIED: hub.crt";
    return {};
  }
  X509* x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  BIO_free(bio);
  if (!x) {
    if (error)
      *error = "DENIED: hub.crt pem";
    return {};
  }
  const int len = i2d_X509(x, nullptr);
  if (len <= 0) {
    X509_free(x);
    if (error)
      *error = "DENIED: hub.crt der";
    return {};
  }
  std::vector<uint8_t> der(static_cast<size_t>(len));
  unsigned char* p = der.data();
  if (i2d_X509(x, &p) != len) {
    X509_free(x);
    if (error)
      *error = "DENIED: hub.crt der";
    return {};
  }
  X509_free(x);
  return der;
}

}  // namespace

bool EnsureHubTls(const std::filesystem::path& hub_store, std::string* error) {
  namespace fs = std::filesystem;
  if (hub_store.empty()) {
    if (error)
      *error = "DENIED: hub tls dir";
    return false;
  }
  const fs::path dir = hub_store / "tls";
  if (IsSymlink(dir)) {
    if (error)
      *error = "DENIED: hub tls dir";
    return false;
  }
  std::error_code ec;
  if (!fs::exists(dir, ec)) {
    fs::create_directories(dir, ec);
    if (ec) {
      if (error)
        *error = "DENIED: hub tls dir";
      return false;
    }
  } else if (!fs::is_directory(dir, ec)) {
    if (error)
      *error = "DENIED: hub tls dir";
    return false;
  }
  ::chmod(dir.c_str(), 0700);

  const fs::path crt = dir / "hub.crt";
  const fs::path key = dir / "hub.key";
  for (const auto& p : {crt, key}) {
    if (IsSymlink(p)) {
      if (error)
        *error = "DENIED: hub tls symlink";
      return false;
    }
  }
  const bool have_crt = IsRegular(crt);
  const bool have_key = IsRegular(key);
  if (have_crt && have_key) {
    struct stat st{};
    if (::stat(key.c_str(), &st) != 0) {
      if (error)
        *error = "DENIED: hub.key";
      return false;
    }
    if ((st.st_mode & 077) != 0) {
      ::chmod(key.c_str(), 0600);
      if (::stat(key.c_str(), &st) != 0 || (st.st_mode & 077) != 0) {
        if (error)
          *error = "DENIED: hub.key mode must be 0600";
        return false;
      }
    }
    return true;
  }
  if (have_crt || have_key) {
    if (error)
      *error = "DENIED: hub tls material incomplete";
    return false;
  }

  std::string crt_pem;
  std::string key_pem;
  if (!GenerateSelfSigned(&crt_pem, &key_pem, error))
    return false;
  if (!WriteBytesNofollowExcl(
          key, reinterpret_cast<const unsigned char*>(key_pem.data()), key_pem.size(), 0600, error))
    return false;
  if (!WriteBytesNofollowExcl(crt,
                              reinterpret_cast<const unsigned char*>(crt_pem.data()),
                              crt_pem.size(),
                              0644,
                              error)) {
    fs::remove(key, ec);
    return false;
  }
  return true;
}

bool HubTlsPinSha256Hex(const std::filesystem::path& hub_store,
                        std::string* pin_hex,
                        std::string* error) {
  if (!pin_hex)
    return false;
  const auto der = CertDerFromPemFile(hub_store / "tls" / "hub.crt", error);
  if (der.empty())
    return false;
  *pin_hex = plna::crypto::Sha256Hex(der);
  return pin_hex->size() == 64;
}

}  // namespace plna::harden
