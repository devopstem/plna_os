#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

struct wl_display;

namespace plna::shell {

struct NestedSurfaceView {
  uintptr_t id = 0;  // stable Surface* key for chrome actions
  int x = 80;
  int y = 120;
  int width = 0;
  int height = 0;
  int stride = 0;
  // Copied ARGB/XRGB pixels for safe compositing on host thread.
  std::vector<uint8_t> pixels;
  std::string title;
  bool has_content = false;
  bool minimized = false;
  bool maximized = false;
};

class NestedCompositor {
 public:
  NestedCompositor();
  ~NestedCompositor();

  NestedCompositor(const NestedCompositor&) = delete;
  NestedCompositor& operator=(const NestedCompositor&) = delete;

  // Creates wayland server socket (default name: plna-0).
  bool Start(const std::string& socket_name, std::string& error);
  void Stop();

  // Dispatch client events (non-blocking-ish).
  void Poll();

  int GetFd() const;
  std::string SocketName() const { return socket_name_; }

  // Snapshot of app surfaces for host compositor paint.
  std::vector<NestedSurfaceView> SnapshotViews() const;

  // Window chrome actions (fail closed if id unknown).
  bool MinimizeView(uintptr_t id);
  bool RestoreView(uintptr_t id);  // unminimize + unmaximize
  bool ToggleMaximizeView(uintptr_t id, int shell_w, int shell_h);
  bool CloseView(uintptr_t id);

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::string socket_name_;
};

}  // namespace plna::shell
