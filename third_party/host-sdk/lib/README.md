# Host scaffold link libs (x86_64)

Relative SONAME trees for `-lcairo` / `-lwayland-client` / `-lwayland-server`
so the demo builds without `*-dev` packages. Runtime still needs the usual
system deps (`libpng`, `libpixman-1`, …) from the distro.

On aarch64 / other hosts, replace these with your platform equivalents or
install `libcairo2-dev` + `libwayland-dev` and point CMake at the system
linker paths.
