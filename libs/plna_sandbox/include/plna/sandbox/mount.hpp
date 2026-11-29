#pragma once

#include <string>
#include <string_view>

namespace plna::sandbox {

// Mount squashfs via squashfuse (FUSE, no root). Returns false on failure.
bool MountSquashfuse(std::string_view image, std::string_view mountpoint,
                     std::string_view squashfuse_bin, std::string& error);

bool UnmountFuse(std::string_view mountpoint, std::string& error);

// Make mounts private + bind RO package tree inside mount namespace.
bool SetupAppMounts(std::string_view package_root, std::string_view data_dir,
                    std::string& error);

}  // namespace plna::sandbox
