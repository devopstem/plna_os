#include "comp_server.hpp"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <mutex>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>
#include <wayland-server-protocol.h>
#include <wayland-server.h>

#include "xdg-shell-server-protocol.h"

namespace plna::shell {
namespace {

struct Pool;
struct Buffer;
struct Surface;
struct ClientState;

struct Pool {
  int fd = -1;
  void* data = nullptr;
  size_t size = 0;
};

struct Buffer {
  Pool* pool = nullptr;
  int32_t offset = 0;
  int32_t width = 0;
  int32_t height = 0;
  int32_t stride = 0;
  uint32_t format = 0;
  wl_resource* resource = nullptr;
};

struct Surface {
  wl_resource* resource = nullptr;
  Buffer* pending = nullptr;
  Buffer* current = nullptr;
  bool damaged = false;
  std::string title = "app";
  int x = 80;
  int y = 140;
  int rest_x = 80;
  int rest_y = 140;
  bool minimized = false;
  bool maximized = false;
  wl_resource* toplevel_res = nullptr;
  ClientState* owner = nullptr;
};

struct XdgSurface {
  Surface* surface = nullptr;
  wl_resource* resource = nullptr;
  bool configured = false;
  uint32_t serial = 1;
};

struct XdgToplevel {
  XdgSurface* xdg = nullptr;
  wl_resource* resource = nullptr;
};

struct ClientState {
  std::vector<std::unique_ptr<Pool>> pools;
  std::vector<std::unique_ptr<Buffer>> buffers;
  std::vector<std::unique_ptr<Surface>> surfaces;
  std::vector<std::unique_ptr<XdgSurface>> xdgs;
  std::vector<std::unique_ptr<XdgToplevel>> tops;
};

struct CompGlobals {
  wl_display* display = nullptr;
  wl_global* compositor = nullptr;
  wl_global* shm = nullptr;
  wl_global* xdg_wm = nullptr;
  std::mutex mu;
  std::vector<Surface*> live_surfaces;
  int next_x = 56;
  int next_y = 370;  // below system-services HUD panel
};

CompGlobals* g = nullptr;

ClientState* GetClient(wl_client* client) {
  return static_cast<ClientState*>(wl_client_get_user_data(client));
}

void DestroyClientData(void* data) {
  auto* cs = static_cast<ClientState*>(data);
  if (!cs || !g) {
    delete cs;
    return;
  }
  {
    std::lock_guard lock(g->mu);
    for (auto& s : cs->surfaces) {
      auto& v = g->live_surfaces;
      v.erase(std::remove(v.begin(), v.end(), s.get()), v.end());
    }
  }
  delete cs;
}

// --- region (stub) ---
void RegionDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
void RegionAdd(wl_client*, wl_resource*, int32_t, int32_t, int32_t, int32_t) {}
void RegionSubtract(wl_client*, wl_resource*, int32_t, int32_t, int32_t, int32_t) {}
const struct wl_region_interface kRegionImpl = {RegionDestroy, RegionAdd, RegionSubtract};

// --- buffer ---
void BufferDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
const struct wl_buffer_interface kBufferImpl = {BufferDestroy};

void BufferResourceDestroy(wl_resource* res) {
  auto* b = static_cast<Buffer*>(wl_resource_get_user_data(res));
  if (!b)
    return;
  b->resource = nullptr;
}

// --- shm pool ---
void PoolCreateBuffer(wl_client* client,
                      wl_resource* resource,
                      uint32_t id,
                      int32_t offset,
                      int32_t width,
                      int32_t height,
                      int32_t stride,
                      uint32_t format) {
  auto* pool = static_cast<Pool*>(wl_resource_get_user_data(resource));
  auto* cs = GetClient(client);
  auto buf = std::make_unique<Buffer>();
  buf->pool = pool;
  buf->offset = offset;
  buf->width = width;
  buf->height = height;
  buf->stride = stride;
  buf->format = format;
  buf->resource = wl_resource_create(client, &wl_buffer_interface, 1, id);
  wl_resource_set_implementation(buf->resource, &kBufferImpl, buf.get(), BufferResourceDestroy);
  cs->buffers.push_back(std::move(buf));
}

void PoolDestroy(wl_client*, wl_resource* resource) {
  wl_resource_destroy(resource);
}
void PoolResize(wl_client*, wl_resource*, int32_t) {}
const struct wl_shm_pool_interface kPoolImpl = {PoolCreateBuffer, PoolDestroy, PoolResize};

void PoolResourceDestroy(wl_resource* resource) {
  auto* pool = static_cast<Pool*>(wl_resource_get_user_data(resource));
  if (!pool)
    return;
  if (pool->data && pool->size) {
    ::munmap(pool->data, pool->size);
    pool->data = nullptr;
  }
  if (pool->fd >= 0) {
    ::close(pool->fd);
    pool->fd = -1;
  }
}

// --- shm ---
void ShmCreatePool(wl_client* client, wl_resource*, uint32_t id, int32_t fd, int32_t size) {
  auto* cs = GetClient(client);
  auto pool = std::make_unique<Pool>();
  pool->fd = fd;
  pool->size = static_cast<size_t>(size);
  pool->data = ::mmap(nullptr, pool->size, PROT_READ, MAP_SHARED, fd, 0);
  if (pool->data == MAP_FAILED) {
    pool->data = nullptr;
    ::close(fd);
    wl_client_post_no_memory(client);
    return;
  }
  wl_resource* res = wl_resource_create(client, &wl_shm_pool_interface, 1, id);
  wl_resource_set_implementation(res, &kPoolImpl, pool.get(), PoolResourceDestroy);
  cs->pools.push_back(std::move(pool));
}
void ShmRelease(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
const struct wl_shm_interface kShmImpl = {ShmCreatePool, ShmRelease};

void BindShm(wl_client* client, void*, uint32_t version, uint32_t id) {
  wl_resource* res = wl_resource_create(client, &wl_shm_interface, version, id);
  wl_resource_set_implementation(res, &kShmImpl, nullptr, nullptr);
  wl_shm_send_format(res, WL_SHM_FORMAT_ARGB8888);
  wl_shm_send_format(res, WL_SHM_FORMAT_XRGB8888);
}

// --- surface ---
void SurfaceDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
void SurfaceAttach(wl_client*, wl_resource* resource, wl_resource* buffer, int32_t, int32_t) {
  auto* s = static_cast<Surface*>(wl_resource_get_user_data(resource));
  s->pending = buffer ? static_cast<Buffer*>(wl_resource_get_user_data(buffer)) : nullptr;
}
void SurfaceDamage(wl_client*, wl_resource* resource, int32_t, int32_t, int32_t, int32_t) {
  auto* s = static_cast<Surface*>(wl_resource_get_user_data(resource));
  s->damaged = true;
}
void SurfaceFrame(wl_client* client, wl_resource*, uint32_t callback) {
  wl_resource* cb = wl_resource_create(client, &wl_callback_interface, 1, callback);
  // Immediate frame done — good enough for host scaffold.
  wl_callback_send_done(cb, 0);
  wl_resource_destroy(cb);
}
void SurfaceSetOpaqueRegion(wl_client*, wl_resource*, wl_resource*) {}
void SurfaceSetInputRegion(wl_client*, wl_resource*, wl_resource*) {}
void SurfaceCommit(wl_client*, wl_resource* resource) {
  auto* s = static_cast<Surface*>(wl_resource_get_user_data(resource));
  if (s->pending) {
    s->current = s->pending;
    s->pending = nullptr;
  }
  s->damaged = true;
}
void SurfaceSetBufferTransform(wl_client*, wl_resource*, int32_t) {}
void SurfaceSetBufferScale(wl_client*, wl_resource*, int32_t) {}
void SurfaceDamageBuffer(wl_client*, wl_resource* resource, int32_t, int32_t, int32_t, int32_t) {
  auto* s = static_cast<Surface*>(wl_resource_get_user_data(resource));
  s->damaged = true;
}
void SurfaceOffset(wl_client*, wl_resource*, int32_t, int32_t) {}

void SurfaceGetRelease(wl_client*, wl_resource*, uint32_t) {}
const struct wl_surface_interface kSurfaceImpl = {SurfaceDestroy,
                                                  SurfaceAttach,
                                                  SurfaceDamage,
                                                  SurfaceFrame,
                                                  SurfaceSetOpaqueRegion,
                                                  SurfaceSetInputRegion,
                                                  SurfaceCommit,
                                                  SurfaceSetBufferTransform,
                                                  SurfaceSetBufferScale,
                                                  SurfaceDamageBuffer,
                                                  SurfaceOffset,
                                                  SurfaceGetRelease};

void SurfaceResourceDestroy(wl_resource* resource) {
  auto* s = static_cast<Surface*>(wl_resource_get_user_data(resource));
  if (!s)
    return;
  std::lock_guard lock(g->mu);
  auto& v = g->live_surfaces;
  v.erase(std::remove(v.begin(), v.end(), s), v.end());
  s->resource = nullptr;
}

// --- compositor ---
void CompositorCreateSurface(wl_client* client, wl_resource*, uint32_t id) {
  auto* cs = GetClient(client);
  auto surf = std::make_unique<Surface>();
  surf->owner = cs;
  surf->resource = wl_resource_create(client, &wl_surface_interface, 4, id);
  {
    std::lock_guard lock(g->mu);
    surf->x = g->next_x;
    surf->y = g->next_y;
    g->next_x += 40;
    g->next_y += 30;
    g->live_surfaces.push_back(surf.get());
  }
  wl_resource_set_implementation(surf->resource, &kSurfaceImpl, surf.get(), SurfaceResourceDestroy);
  cs->surfaces.push_back(std::move(surf));
}
void CompositorCreateRegion(wl_client* client, wl_resource*, uint32_t id) {
  wl_resource* res = wl_resource_create(client, &wl_region_interface, 1, id);
  wl_resource_set_implementation(res, &kRegionImpl, nullptr, nullptr);
}
void CompositorRelease(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
const struct wl_compositor_interface kCompositorImpl = {
    CompositorCreateSurface, CompositorCreateRegion, CompositorRelease};

void BindCompositor(wl_client* client, void*, uint32_t version, uint32_t id) {
  wl_resource* res = wl_resource_create(client, &wl_compositor_interface, version, id);
  wl_resource_set_implementation(res, &kCompositorImpl, nullptr, nullptr);
}

// --- xdg ---
void XdgToplevelDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
void XdgToplevelSetParent(wl_client*, wl_resource*, wl_resource*) {}
void XdgToplevelSetTitle(wl_client*, wl_resource* resource, const char* title) {
  auto* top = static_cast<XdgToplevel*>(wl_resource_get_user_data(resource));
  if (top && top->xdg && top->xdg->surface) {
    top->xdg->surface->title = title ? title : "app";
  }
}
void XdgToplevelSetAppId(wl_client*, wl_resource*, const char*) {}
void XdgToplevelShowWindowMenu(wl_client*, wl_resource*, wl_resource*, uint32_t, int32_t, int32_t) {
}
void XdgToplevelMove(wl_client*, wl_resource*, wl_resource*, uint32_t) {}
void XdgToplevelResize(wl_client*, wl_resource*, wl_resource*, uint32_t, uint32_t) {}
void XdgToplevelSetMaxSize(wl_client*, wl_resource*, int32_t, int32_t) {}
void XdgToplevelSetMinSize(wl_client*, wl_resource*, int32_t, int32_t) {}
void XdgToplevelSetMaximized(wl_client*, wl_resource* resource) {
  auto* top = static_cast<XdgToplevel*>(wl_resource_get_user_data(resource));
  if (top && top->xdg && top->xdg->surface) {
    auto* s = top->xdg->surface;
    if (!s->maximized) {
      s->rest_x = s->x;
      s->rest_y = s->y;
      s->maximized = true;
      s->minimized = false;
    }
  }
}
void XdgToplevelUnsetMaximized(wl_client*, wl_resource* resource) {
  auto* top = static_cast<XdgToplevel*>(wl_resource_get_user_data(resource));
  if (top && top->xdg && top->xdg->surface) {
    auto* s = top->xdg->surface;
    s->maximized = false;
    s->x = s->rest_x;
    s->y = s->rest_y;
  }
}
void XdgToplevelSetFullscreen(wl_client*, wl_resource*, wl_resource*) {}
void XdgToplevelUnsetFullscreen(wl_client*, wl_resource*) {}
void XdgToplevelSetMinimized(wl_client*, wl_resource* resource) {
  auto* top = static_cast<XdgToplevel*>(wl_resource_get_user_data(resource));
  if (top && top->xdg && top->xdg->surface) {
    top->xdg->surface->minimized = true;
  }
}

const struct xdg_toplevel_interface kXdgToplevelImpl = {XdgToplevelDestroy,
                                                        XdgToplevelSetParent,
                                                        XdgToplevelSetTitle,
                                                        XdgToplevelSetAppId,
                                                        XdgToplevelShowWindowMenu,
                                                        XdgToplevelMove,
                                                        XdgToplevelResize,
                                                        XdgToplevelSetMaxSize,
                                                        XdgToplevelSetMinSize,
                                                        XdgToplevelSetMaximized,
                                                        XdgToplevelUnsetMaximized,
                                                        XdgToplevelSetFullscreen,
                                                        XdgToplevelUnsetFullscreen,
                                                        XdgToplevelSetMinimized};

void XdgSurfaceDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
void XdgSurfaceGetToplevel(wl_client* client, wl_resource* resource, uint32_t id) {
  auto* xdg = static_cast<XdgSurface*>(wl_resource_get_user_data(resource));
  auto* cs = GetClient(client);
  if (!xdg || !cs || !xdg->resource)
    return;
  auto top = std::make_unique<XdgToplevel>();
  top->xdg = xdg;
  top->resource = wl_resource_create(client, &xdg_toplevel_interface, 1, id);
  if (!top->resource)
    return;
  wl_resource_set_implementation(top->resource, &kXdgToplevelImpl, top.get(), nullptr);
  if (xdg->surface)
    xdg->surface->toplevel_res = top->resource;
  // Send configure so client can attach first buffer.
  wl_array states;
  wl_array_init(&states);
  xdg_toplevel_send_configure(top->resource, 640, 400, &states);
  wl_array_release(&states);
  xdg_surface_send_configure(xdg->resource, xdg->serial++);
  cs->tops.push_back(std::move(top));
}
void XdgSurfaceGetPopup(wl_client*, wl_resource*, uint32_t, wl_resource*, wl_resource*) {}
void XdgSurfaceSetWindowGeometry(wl_client*, wl_resource*, int32_t, int32_t, int32_t, int32_t) {}
void XdgSurfaceAckConfigure(wl_client*, wl_resource* resource, uint32_t) {
  auto* xdg = static_cast<XdgSurface*>(wl_resource_get_user_data(resource));
  xdg->configured = true;
}
const struct xdg_surface_interface kXdgSurfaceImpl = {XdgSurfaceDestroy,
                                                      XdgSurfaceGetToplevel,
                                                      XdgSurfaceGetPopup,
                                                      XdgSurfaceSetWindowGeometry,
                                                      XdgSurfaceAckConfigure};

void XdgWmDestroy(wl_client*, wl_resource* res) {
  wl_resource_destroy(res);
}
void XdgWmCreatePositioner(wl_client* client, wl_resource*, uint32_t id) {
  // Minimal unused positioner resource.
  wl_resource_create(client, &xdg_positioner_interface, 1, id);
}
void XdgWmGetXdgSurface(wl_client* client, wl_resource*, uint32_t id, wl_resource* surface_res) {
  auto* cs = GetClient(client);
  auto* surface = static_cast<Surface*>(wl_resource_get_user_data(surface_res));
  auto xdg = std::make_unique<XdgSurface>();
  xdg->surface = surface;
  xdg->resource = wl_resource_create(client, &xdg_surface_interface, 1, id);
  wl_resource_set_implementation(xdg->resource, &kXdgSurfaceImpl, xdg.get(), nullptr);
  cs->xdgs.push_back(std::move(xdg));
}
void XdgWmPong(wl_client*, wl_resource*, uint32_t) {}
const struct xdg_wm_base_interface kXdgWmImpl = {
    XdgWmDestroy, XdgWmCreatePositioner, XdgWmGetXdgSurface, XdgWmPong};

void BindXdgWm(wl_client* client, void*, uint32_t version, uint32_t id) {
  wl_resource* res = wl_resource_create(client, &xdg_wm_base_interface, version, id);
  wl_resource_set_implementation(res, &kXdgWmImpl, nullptr, nullptr);
}

void ClientCreated(struct wl_listener*, void* data) {
  auto* client = static_cast<wl_client*>(data);
  auto* cs = new ClientState();
  wl_client_set_user_data(client, cs, DestroyClientData);
}

}  // namespace

struct NestedCompositor::Impl {
  wl_display* display = nullptr;
  wl_event_loop* loop = nullptr;
  wl_listener client_listener{};
};

NestedCompositor::NestedCompositor() : impl_(std::make_unique<Impl>()) {}
NestedCompositor::~NestedCompositor() {
  Stop();
}

bool NestedCompositor::Start(const std::string& socket_name, std::string& error) {
  if (impl_->display)
    return true;
  g = new CompGlobals();
  impl_->display = wl_display_create();
  if (!impl_->display) {
    error = "wl_display_create failed";
    return false;
  }
  g->display = impl_->display;
  impl_->loop = wl_display_get_event_loop(impl_->display);

  socket_name_ = socket_name.empty() ? "plna-0" : socket_name;
  // Absolute path → bind under sysroot run/plna-app-ipc (Landlock-visible).
  // Relative name → legacy XDG_RUNTIME_DIR (demos without a sysroot).
  if (!socket_name_.empty() && socket_name_[0] == '/') {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(fs::path(socket_name_).parent_path(), ec);
    fs::remove(socket_name_, ec);
    const int sfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (sfd < 0) {
      error = "nested wayland socket() failed";
      wl_display_destroy(impl_->display);
      impl_->display = nullptr;
      return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (socket_name_.size() >= sizeof(addr.sun_path)) {
      ::close(sfd);
      error = "nested wayland path too long";
      wl_display_destroy(impl_->display);
      impl_->display = nullptr;
      return false;
    }
    std::memcpy(addr.sun_path, socket_name_.data(), socket_name_.size());
    if (::bind(sfd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        ::listen(sfd, 128) != 0) {
      ::close(sfd);
      error = "nested wayland bind/listen failed";
      wl_display_destroy(impl_->display);
      impl_->display = nullptr;
      return false;
    }
    ::fchmod(sfd, 0600);
    if (wl_display_add_socket_fd(impl_->display, sfd) != 0) {
      ::close(sfd);
      error = "wl_display_add_socket_fd failed";
      wl_display_destroy(impl_->display);
      impl_->display = nullptr;
      return false;
    }
    // display owns the fd after success.
  } else if (wl_display_add_socket(impl_->display, socket_name_.c_str()) != 0) {
    error = "wl_display_add_socket failed (is " + socket_name_ + " in use?)";
    wl_display_destroy(impl_->display);
    impl_->display = nullptr;
    return false;
  }

  g->compositor =
      wl_global_create(impl_->display, &wl_compositor_interface, 4, nullptr, BindCompositor);
  g->shm = wl_global_create(impl_->display, &wl_shm_interface, 1, nullptr, BindShm);
  g->xdg_wm = wl_global_create(impl_->display, &xdg_wm_base_interface, 2, nullptr, BindXdgWm);

  impl_->client_listener.notify = ClientCreated;
  wl_display_add_client_created_listener(impl_->display, &impl_->client_listener);

  std::cout << "plna-shell: nested compositor WAYLAND_DISPLAY=" << socket_name_ << "\n";
  return true;
}

void NestedCompositor::Stop() {
  if (!impl_->display)
    return;
  wl_display_destroy_clients(impl_->display);
  wl_display_destroy(impl_->display);
  impl_->display = nullptr;
  delete g;
  g = nullptr;
}

void NestedCompositor::Poll() {
  if (!impl_->display)
    return;
  wl_event_loop_dispatch(impl_->loop, 0);
  wl_display_flush_clients(impl_->display);
}

int NestedCompositor::GetFd() const {
  if (!impl_->display)
    return -1;
  return wl_event_loop_get_fd(impl_->loop);
}

std::vector<NestedSurfaceView> NestedCompositor::SnapshotViews() const {
  std::vector<NestedSurfaceView> out;
  if (!g)
    return out;
  std::lock_guard lock(g->mu);
  for (Surface* s : g->live_surfaces) {
    if (!s || !s->current || !s->current->pool || !s->current->pool->data) {
      continue;
    }
    Buffer* b = s->current;
    if (b->width <= 0 || b->height <= 0 || b->stride <= 0)
      continue;
    NestedSurfaceView v;
    v.id = reinterpret_cast<uintptr_t>(s);
    v.x = s->x;
    v.y = s->y;
    v.width = b->width;
    v.height = b->height;
    v.stride = b->stride;
    v.title = s->title;
    v.minimized = s->minimized;
    v.maximized = s->maximized;
    if (s->minimized) {
      // Title-bar chip only — no pixel blit while minimized.
      v.has_content = false;
      out.push_back(std::move(v));
      continue;
    }
    const size_t bytes = static_cast<size_t>(b->stride) * static_cast<size_t>(b->height);
    if (static_cast<size_t>(b->offset) + bytes > b->pool->size)
      continue;
    const auto* src = static_cast<const uint8_t*>(b->pool->data) + b->offset;
    v.pixels.assign(src, src + bytes);
    v.has_content = true;
    out.push_back(std::move(v));
  }
  return out;
}

namespace {

Surface* FindSurfaceLocked(uintptr_t id) {
  if (!g || id == 0)
    return nullptr;
  auto* s = reinterpret_cast<Surface*>(id);
  for (Surface* live : g->live_surfaces) {
    if (live == s)
      return s;
  }
  return nullptr;
}

}  // namespace

bool NestedCompositor::MinimizeView(uintptr_t id) {
  if (!g)
    return false;
  std::lock_guard lock(g->mu);
  Surface* s = FindSurfaceLocked(id);
  if (!s)
    return false;
  s->minimized = true;
  return true;
}

bool NestedCompositor::RestoreView(uintptr_t id) {
  if (!g)
    return false;
  std::lock_guard lock(g->mu);
  Surface* s = FindSurfaceLocked(id);
  if (!s)
    return false;
  s->minimized = false;
  if (s->maximized) {
    s->maximized = false;
    s->x = s->rest_x;
    s->y = s->rest_y;
  }
  return true;
}

bool NestedCompositor::ToggleMaximizeView(uintptr_t id, int shell_w, int shell_h) {
  if (!g)
    return false;
  std::lock_guard lock(g->mu);
  Surface* s = FindSurfaceLocked(id);
  if (!s)
    return false;
  s->minimized = false;
  if (s->maximized) {
    s->maximized = false;
    s->x = s->rest_x;
    s->y = s->rest_y;
  } else {
    s->rest_x = s->x;
    s->rest_y = s->y;
    s->maximized = true;
    s->x = 24;
    s->y = 48;
    (void)shell_w;
    (void)shell_h;
  }
  return true;
}

bool NestedCompositor::CloseView(uintptr_t id) {
  if (!g)
    return false;
  wl_resource* top = nullptr;
  {
    std::lock_guard lock(g->mu);
    Surface* s = FindSurfaceLocked(id);
    if (!s)
      return false;
    top = s->toplevel_res;
  }
  if (top) {
    xdg_toplevel_send_close(top);
    return true;
  }
  return false;
}

}  // namespace plna::shell
