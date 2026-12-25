#ifndef _WIN32
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>

int64_t moonnet_vfs_file_size(const char *path) {
  if (!path) return -1;
#ifdef _WIN32
  struct __stat64 st;
  if (_stat64(path, &st) != 0) return -1;
  return (int64_t)st.st_size;
#else
  struct stat st;
  if (stat(path, &st) != 0) return -1;
  return (int64_t)st.st_size;
#endif
}

int32_t moonnet_vfs_read_at(
    const char *path,
    int64_t offset,
    uint8_t *dst,
    int32_t len) {
  if (!path || !dst || offset < 0 || len < 0) return -1;
  if (len == 0) return 0;
  FILE *fp = fopen(path, "rb");
  if (!fp) return -1;
#ifdef _WIN32
  if (_fseeki64(fp, offset, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
#else
  if (fseeko(fp, (off_t)offset, SEEK_SET) != 0) {
    fclose(fp);
    return -1;
  }
#endif
  size_t n = fread(dst, 1, (size_t)len, fp);
  int err = ferror(fp);
  fclose(fp);
  if (err != 0) return -1;
  return (int32_t)n;
}
